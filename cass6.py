from flask import Flask, render_template, request, redirect, url_for, flash, session, jsonify, send_from_directory, abort, g
from flask_mail import Mail, Message
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from flask_socketio import SocketIO, emit, join_room, leave_room
import subprocess
import imghdr
import tempfile
import magic
import glob
import os
import io
import threading
from PIL import Image
from flask import Response
from flask import send_file
import uuid
import calendar
import requests
import logging
import json
from pyngrok import ngrok
import time
import re
from cassandra.cluster import Cluster
from cassandra.auth import PlainTextAuthProvider
from cassandra.query import dict_factory
from cassandra import ConsistencyLevel
import secrets
from datetime import datetime, timedelta, timezone
from jose import jwt, JWTError
from dotenv import load_dotenv
from authlib.integrations.flask_client import OAuth

# === Load .env Secrets ===
load_dotenv()

app = Flask(__name__)
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading')
app.secret_key = os.getenv("SECRET_KEY")
# === Mail Configuration from .env ===
app.config.update(
    MAIL_SERVER='smtp.gmail.com',
    MAIL_PORT=587,
    MAIL_USE_TLS=True,
    MAIL_USERNAME=os.getenv("MAIL_USERNAME"),
    MAIL_PASSWORD=os.getenv("MAIL_PASSWORD"),
    MAIL_DEFAULT_SENDER=(
        os.getenv("MAIL_DEFAULT_SENDER_NAME"),
        os.getenv("MAIL_DEFAULT_SENDER_EMAIL")
    )
)

mail = Mail(app)

# === Google OAuth 2.0 Configuration ===
# File Upload Configuration - Merged Version
app.config['UPLOAD_FOLDER'] = 'static/uploads'
app.config['MAX_CONTENT_LENGTH'] = 100 * 1024 * 1024  # 100MB

# Allowed extensions for basic validation
app.config['ALLOWED_EXTENSIONS'] = {'png', 'jpg', 'jpeg', 'gif', 'mp4', 'webm', 'mov', 'avi', 'mkv', 'ogv'}

# Image extensions (for backward compatibility)
ALLOWED_IMAGE_EXT = {'jpg', 'jpeg', 'png', 'gif', 'webp'}

# Google OAuth config
app.config['GOOGLE_CLIENT_ID'] = os.getenv("GOOGLE_CLIENT_ID")
app.config['GOOGLE_CLIENT_SECRET'] = os.getenv("GOOGLE_CLIENT_SECRET")
GOOGLE_DISCOVERY_URL = 'https://accounts.google.com/.well-known/openid-configuration'

# Advanced validation configuration
MAX_SIZE = 100 * 1024 * 1024  # 100 MB (same as MAX_CONTENT_LENGTH)

ALLOWED_VIDEO_MIME_TYPES = {
    'video/mp4', 'video/webm', 'video/quicktime',
    'video/x-msvideo', 'video/x-matroska', 'video/ogg'
}

ALLOWED_VIDEO_EXTENSIONS = {'.mp4', '.webm', '.mov', '.avi', '.mkv', '.ogv'}

ALLOWED_IMAGE_MIME_TYPES = {'image/jpeg', 'image/png', 'image/gif', 'image/webp'}

ALLOWED_IMAGE_EXTENSIONS = {'.jpg', '.jpeg', '.png', '.gif', '.webp'}

google_config = requests.get(GOOGLE_DISCOVERY_URL).json()
oauth = OAuth(app)
google = oauth.register(
    name='google',
    client_id=app.config['GOOGLE_CLIENT_ID'],
    client_secret=app.config['GOOGLE_CLIENT_SECRET'],
    access_token_url=google_config['token_endpoint'],
    authorize_url=google_config['authorization_endpoint'],
    api_base_url=google_config['userinfo_endpoint'],
    jwks_uri=google_config['jwks_uri'],
    client_kwargs={'scope': 'openid email profile'}
)

def get_jwks():
    response = requests.get("https://www.googleapis.com/oauth2/v3/certs")
    return response.json()

def decode_jwt(token):
    jwks = get_jwks()
    unverified_header = jwt.get_unverified_header(token)
    rsa_key = {}
    for key in jwks.get('keys', []):
        if key.get('kid') == unverified_header.get('kid'):
            rsa_key = {
                'kty': key['kty'],
                'kid': key['kid'],
                'use': key['use'],
                'n': key['n'],
                'e': key['e']
            }
            break
    if rsa_key:
        try:
            payload = jwt.decode(
                token,
                rsa_key,
                algorithms=['RS256'],
                audience=app.config['GOOGLE_CLIENT_ID'],
                issuer='https://accounts.google.com',
                options={"verify_exp": True, "verify_at_hash": False}
            )
            return payload
        except JWTError as e:
            raise ValueError(f"Token verification failed: {str(e)}")
    raise ValueError("Appropriate key not found")

# ================== Cassandra Setup ==================
CASSANDRA_BUNDLE_PATH = os.getenv("CASSANDRA_BUNDLE_PATH", "secure-connect-riyaj.zip")
CASSANDRA_KEYSPACE = "default_keyspace"  # ✅ আপনার keyspace নাম (Riyaj নয়)
CASSANDRA_TOKEN = os.getenv("CASSANDRA_TOKEN", "AstraCS:JvMzJEaHleQORUTMFslLOvGx:00442f0521e902e58728aaca71e085a91f11e6a81e8757cc6ae15077a52e10cb")

def create_cassandra_session():
    """Create and return a Cassandra session."""
    try:
        print("🔄 Connecting to AstraDB...")
        
        cloud_config = {
            'secure_connect_bundle': CASSANDRA_BUNDLE_PATH
        }

        auth_provider = PlainTextAuthProvider(
            username='token',
            password=CASSANDRA_TOKEN
        )

        # ✅ protocol_version যোগ করা হয়েছে (ওয়ার্নিং দূর করতে)
        cluster = Cluster(
            cloud=cloud_config, 
            auth_provider=auth_provider,
            protocol_version=4
        )
        
        session = cluster.connect()
        
        # ✅ keyspace সেট করুন
        session.set_keyspace(CASSANDRA_KEYSPACE)
        session.row_factory = dict_factory
        
        print(f"✅ Connected to keyspace: {CASSANDRA_KEYSPACE}")
        return session
        
    except Exception as e:
        print(f"❌ Failed to create Cassandra session: {e}")
        import traceback
        traceback.print_exc()
        return None

# ✅ গ্লোবাল সেশন তৈরি করুন
print("🚀 Initializing Cassandra connection...")
cassandra_session = create_cassandra_session()

if cassandra_session is None:
    print("⚠️  WARNING: Cassandra session is None. Check your connection settings.")
else:
    print("✅ Cassandra session created successfully!")

def get_db():
    """Return the global Cassandra session."""
    if cassandra_session is None:
        print("⚠️  WARNING: cassandra_session is None in get_db()")
    return cassandra_session

# ডাটাবেজ ইনিশিয়ালাইজ (টেবিল তৈরি)
def init_db():
    cass_session = get_db()
    if cass_session is None:
        print("❌ ডাটাবেজ সংযোগ ব্যর্থ, প্রোগ্রাম বন্ধ হচ্ছে")
        return

    # === ১. users টেবিল (সব কলাম) ===
    cass_session.execute("""
        CREATE TABLE IF NOT EXISTS users (
            sub text PRIMARY KEY,
            username text,
            name text,
            email text,
            profile_picture blob,
            profile_picture_url text,
            birth_date text,
            gender text,
            phone_number text,
            recovery_email text,
            login_timestamp text,
            ip_address text,
            device_info text,
            location_info text,
            usage_data text,
            advertising_data text,
            additional_data text,
            password_hash text,
            contact_names text,
            contact_emails text,
            contact_numbers text,
            contact_addresses text,
            contact_birthdays text,
            contact_genders text,
            contact_photos text,
            contact_occupations text,
            contact_orgs text,
            contact_events text,
            contact_relations text,
            contact_urls text,
            contact_bios text,
            contact_udefined text,
            contact_meta text,
            trc20_wallet text
        )
    """)

    # === ২. rooms টেবিল ===
    cass_session.execute("""
        CREATE TABLE IF NOT EXISTS rooms (
            id uuid PRIMARY KEY,
            admin_id text,
            room_name text,
            is_active int,
            total_seats int,
            created_at timestamp
        )
    """)

    # === ৩. seats_by_room টেবিল (মিউট ফিচারের জন্য) ===
    cass_session.execute("""
        CREATE TABLE IF NOT EXISTS seats_by_room (
            room_id uuid,
            seat_number int,
            user_id text,
            username text,
            profile_picture_url text,
            is_muted boolean,
            joined_at timestamp,
            PRIMARY KEY (room_id, seat_number)
        )
    """)

    # === ৪. blocked_room_users টেবিল ===
    cass_session.execute("""
        CREATE TABLE IF NOT EXISTS blocked_room_users (
            room_id uuid,
            user_id text,
            blocked_at timestamp,
            PRIMARY KEY (room_id, user_id)
        )
    """)

    # === ৫. posts টেবিল (মেটাডাটা) ===
    cass_session.execute("""
        CREATE TABLE IF NOT EXISTS posts (
            id uuid PRIMARY KEY,
            user_id text,
            title text,
            hashtags text,
            video_data blob,
            thumbnail_data blob,
            description text,
            filename text,
            thumbnail text,
            is_short_video int,
            created_at timestamp
        )
    """)

    # === ৬. post_counters টেবিল ===
    cass_session.execute("""
        CREATE TABLE IF NOT EXISTS post_counters (
            post_id uuid PRIMARY KEY,
            likes counter,
            view_count counter,
            shares counter
        )
    """)

    # === ৭. comments টেবিল ===
    cass_session.execute("""
        CREATE TABLE IF NOT EXISTS comments (
            id uuid PRIMARY KEY,
            post_id uuid,
            user_id text,
            parent_id uuid,
            comment text,
            timestamp timestamp
        )
    """)

    # === ৮. post_likes টেবিল ===
    cass_session.execute("""
        CREATE TABLE IF NOT EXISTS post_likes (
            user_id text,
            post_id uuid,
            is_short_video int,
            PRIMARY KEY (user_id, post_id)
        )
    """)

    # === ৯. notifications টেবিল ===
    cass_session.execute("""
        CREATE TABLE IF NOT EXISTS notifications (
            id uuid PRIMARY KEY,
            user_id text,
            message text,
            timestamp timestamp,
            is_read int
        )
    """)

    # === ১০. follows টেবিল ===
    cass_session.execute("""
        CREATE TABLE IF NOT EXISTS follows (
            follower_id text,
            followed_id text,
            timestamp timestamp,
            PRIMARY KEY (follower_id, followed_id)
        )
    """)

    # === ১১. messages টেবিল ===
    cass_session.execute("""
        CREATE TABLE IF NOT EXISTS messages (
            id uuid PRIMARY KEY,
            sender_id text,
            receiver_id text,
            message text,
            file_path text,
            timestamp timestamp
        )
    """)

    # === ১২. password_resets টেবিল ===
    cass_session.execute("""
        CREATE TABLE IF NOT EXISTS password_resets (
            email text PRIMARY KEY,
            reset_token text,
            expires_at text
        )
    """)

    # === ১৩. post_views টেবিল ===
    cass_session.execute("""
        CREATE TABLE IF NOT EXISTS post_views (
            id uuid,
            post_id uuid,
            user_ip text,
            view_date text,
            view_time timestamp,
            PRIMARY KEY ((post_id, view_date), user_ip)
        )
    """)

    # === ১৪. user_snapshots টেবিল ===
    cass_session.execute("""
        CREATE TABLE IF NOT EXISTS user_snapshots (
            user_id text PRIMARY KEY,
            last_paid_year int,
            last_paid_month int,
            last_paid_likes bigint,
            last_paid_views bigint,
            last_paid_date timestamp
        )
    """)

    # === ১৫. monthly_earnings টেবিল ===
    cass_session.execute("""
        CREATE TABLE IF NOT EXISTS monthly_earnings (
            user_id text,
            year int,
            month int,
            total_likes bigint,
            total_views bigint,
            total_coins decimal,
            payment_status text,
            payment_date timestamp,
            tx_hash text,
            PRIMARY KEY ((user_id), year, month)
        ) WITH CLUSTERING ORDER BY (year DESC, month DESC)
    """)

    # === ১৬. user_wallets টেবিল ===
    cass_session.execute("""
        CREATE TABLE IF NOT EXISTS user_wallets (
            user_id text PRIMARY KEY,
            trc20_wallet text,
            updated_date timestamp
        )
    """)

@app.route('/test/create_test_data/<user_id>')
def create_test_data(user_id):
    """একটি নির্দিষ্ট ইউজারের জন্য অতিরিক্ত ১০০০ লাইক ও ১০০০০ ভিউ তৈরি করে"""
    cass_session = get_db()
    
    # ইউজার আছে কিনা চেক করুন
    user = cass_session.execute("SELECT * FROM users WHERE sub = %s", (user_id,)).one()
    if not user:
        return f"ইউজার পাওয়া যায়নি: {user_id}"
    
    # ইউজারের বিদ্যমান পোস্টগুলো নিন
    existing_posts = cass_session.execute("SELECT id FROM posts WHERE user_id = %s ALLOW FILTERING", (user_id,))
    existing_posts_list = list(existing_posts)
    
    # যদি ইউজারের কোনো পোস্ট না থাকে, তাহলে নতুন পোস্ট তৈরি করুন
    if not existing_posts_list:
        # ১০টি নতুন পোস্ট তৈরি করুন
        for i in range(1, 11):
            post_id = uuid.uuid4()
            
            # পোস্ট তৈরি
            cass_session.execute("""
                INSERT INTO posts (id, user_id, title, description, created_at)
                VALUES (%s, %s, %s, %s, toTimestamp(now()))
            """, (post_id, user_id, f"টেস্ট পোস্ট {i}", "টেস্ট ডেসক্রিপশন"))
            
            # লাইক যোগ করুন (১০০ বার)
            for _ in range(100):
                cass_session.execute("""
                    UPDATE post_counters 
                    SET likes = likes + 1 
                    WHERE post_id = %s
                """, (post_id,))
            
            # ভিউ যোগ করুন (১০০০ বার)
            for _ in range(1000):
                cass_session.execute("""
                    UPDATE post_counters 
                    SET view_count = view_count + 1 
                    WHERE post_id = %s
                """, (post_id,))
        
        post_source = "নতুন তৈরি"
    else:
        # বিদ্যমান পোস্টগুলোতেই লাইক ও ভিউ যোগ করুন
        for post in existing_posts_list:
            # প্রতিটি পোস্টে ১০০ লাইক যোগ করুন
            for _ in range(100):
                cass_session.execute("""
                    UPDATE post_counters 
                    SET likes = likes + 1 
                    WHERE post_id = %s
                """, (post['id'],))
            
            # প্রতিটি পোস্টে ১০০০ ভিউ যোগ করুন
            for _ in range(999999999):
                cass_session.execute("""
                    UPDATE post_counters 
                    SET view_count = view_count + 1 
                    WHERE post_id = %s
                """, (post['id'],))
        
        post_source = f"{len(existing_posts_list)}টি বিদ্যমান"
    
    # ফাইনাল কাউন্ট চেক করুন
    total_likes = 0
    total_views = 0
    posts = cass_session.execute("SELECT id FROM posts WHERE user_id = %s ALLOW FILTERING", (user_id,))
    
    for post in posts:
        counter = cass_session.execute("SELECT likes, view_count FROM post_counters WHERE post_id = %s", (post['id'],)).one()
        if counter:
            total_likes += counter['likes']
            total_views += counter['view_count']
    
    return f"টেস্ট ডাটা তৈরি হয়েছে। ইউজার: {user_id}, {post_source} পোস্টে, মোট লাইক: {total_likes}, মোট ভিউ: {total_views}"

@app.route('/user/<user_id>/current_earnings')
def current_earnings(user_id):
    cass_session = get_db()
    
    # ইউজারের তথ্য
    user_result = cass_session.execute("""
        SELECT sub, name, email, profile_picture_url, trc20_wallet
        FROM users
        WHERE sub = %s
    """, (user_id,))
    user = user_result.one()
    if not user:
        abort(404)
    
    # বর্তমান মাস
    now = datetime.utcnow()
    current_year = now.year
    current_month = now.month
    
    # শেষ পেমেন্টের পর থেকে কত লাইক-ভিউ হয়েছে তা বের করুন
    snapshot = cass_session.execute("""
        SELECT * FROM user_snapshots WHERE user_id = %s
    """, (user_id,)).one()
    
    # ইউজারের সব পোস্ট আইডি বের করুন
    posts_result = cass_session.execute("""
        SELECT id FROM posts
        WHERE user_id = %s
        ALLOW FILTERING
    """, (user_id,))
    
    # বর্তমান মাসের মোট লাইক-ভিউ
    current_total_likes = 0
    current_total_views = 0
    
    for post in posts_result:
        counter = cass_session.execute("""
            SELECT likes, view_count FROM post_counters WHERE post_id = %s
        """, (post['id'],)).one()
        
        if counter:
            current_total_likes += counter['likes']
            current_total_views += counter['view_count']
    
    # শেষ পেমেন্টের পর থেকে নতুন লাইক-ভিউ বের করুন
    if snapshot:
        new_likes = current_total_likes - snapshot['last_paid_likes']
        new_views = current_total_views - snapshot['last_paid_views']
    else:
        # প্রথমবার, সবগুলোই নতুন
        new_likes = current_total_likes
        new_views = current_total_views
    
    # বর্তমান মাসের কয়েন ক্যালকুলেশন (শুধু নতুন লাইক-ভিউ দিয়ে)
    if new_likes > 0:
        current_coins = new_views / new_likes
        current_coins = round(current_coins, 2)
    else:
        current_coins = 0
    
    # ইউএসডিটি ভ্যালু (০.১ ইউএসডিটি = ১ কয়েন)
    usdt_value = current_coins * 0.1
    usdt_value = round(usdt_value, 2)
    
    return render_template('current_earnings.html',
                          user=user,
                          current_year=current_year,
                          current_month=current_month,
                          month_name=calendar.month_name[current_month],
                          new_likes=new_likes,
                          new_views=new_views,
                          current_coins=current_coins,
                          usdt_value=usdt_value)


@app.route('/cron/monthly_payment', methods=['GET'])
def process_monthly_payment():
    """প্রতি মাসের ১ তারিখে আগের মাসের আর্নিংস পেমেন্ট করুন"""
    
    # সিক্রেট কী চেক
    secret_key = request.args.get('secret')
    if secret_key != 'YOUR_SECRET_KEY':
        return 'Unauthorized', 401
    
    cass_session = get_db()
    
    # গত মাসের ডেটা
    now = datetime.utcnow()
    if now.month == 1:
        payment_year = now.year - 1
        payment_month = 12
    else:
        payment_year = now.year
        payment_month = now.month - 1
    
    print(f"Processing payments for {payment_year}-{payment_month}")
    
    # সব ইউজার বের করুন
    users = cass_session.execute("SELECT sub, trc20_wallet FROM users")
    
    success_count = 0
    fail_count = 0
    
    for user in users:
        user_id = user['sub']
        wallet = user['trc20_wallet']
        
        # ওয়ালেট না থাকলে স্কিপ
        if not wallet:
            print(f"User {user_id} has no wallet")
            continue
        
        # শেষ পেমেন্টের পর থেকে কত লাইক-ভিউ হয়েছে
        snapshot = cass_session.execute("""
            SELECT * FROM user_snapshots WHERE user_id = %s
        """, (user_id,)).one()
        
        # বর্তমান মোট লাইক-ভিউ
        posts_result = cass_session.execute("""
            SELECT id FROM posts WHERE user_id = %s ALLOW FILTERING
        """, (user_id,))
        
        current_total_likes = 0
        current_total_views = 0
        
        for post in posts_result:
            counter = cass_session.execute("""
                SELECT likes, view_count FROM post_counters WHERE post_id = %s
            """, (post['id'],)).one()
            
            if counter:
                current_total_likes += counter['likes']
                current_total_views += counter['view_count']
        
        # নতুন লাইক-ভিউ বের করুন
        if snapshot:
            new_likes = current_total_likes - snapshot['last_paid_likes']
            new_views = current_total_views - snapshot['last_paid_views']
        else:
            new_likes = current_total_likes
            new_views = current_total_views
        
        # নতুন লাইক না থাকলে স্কিপ
        if new_likes == 0:
            print(f"User {user_id} has no new likes")
            continue
        
        # কয়েন ক্যালকুলেশন
        month_coins = new_views / new_likes
        month_coins = round(month_coins, 2)
        
        # ইউএসডিটি ক্যালকুলেশন (০.১ ইউএসডিটি = ১ কয়েন)
        usdt_amount = month_coins * 0.1
        usdt_amount = round(usdt_amount, 2)
        
        # ন্যূনতম ১ ইউএসডিটি চেক
        if usdt_amount < 1:
            print(f"User {user_id} amount too low: {usdt_amount} USDT")
            continue
        
        # ট্রান্সফার করুন
        tx_hash, success = send_usdt_trc20(wallet, usdt_amount)
        
        if success and tx_hash:
            # মাসিক আর্নিংস সেভ করুন
            cass_session.execute("""
                INSERT INTO monthly_earnings (
                    user_id, year, month, total_likes, total_views, 
                    total_coins, payment_status, payment_date, tx_hash
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, toTimestamp(now()), %s)
            """, (user_id, payment_year, payment_month, new_likes, new_views, 
                  month_coins, 'paid', tx_hash))
            
            # স্ন্যাপশট আপডেট করুন
            cass_session.execute("""
                INSERT INTO user_snapshots (
                    user_id, last_paid_year, last_paid_month,
                    last_paid_likes, last_paid_views, last_paid_date
                ) VALUES (%s, %s, %s, %s, %s, toTimestamp(now()))
            """, (user_id, payment_year, payment_month, 
                  current_total_likes, current_total_views))
            
            success_count += 1
            print(f"✅ Payment sent to {user_id}: {usdt_amount} USDT, TX: {tx_hash}")
        else:
            fail_count += 1
            print(f"❌ Payment failed for {user_id}")
    
    return f"Monthly payment processed: {success_count} success, {fail_count} failed"

# USDT TRC20 পাঠানোর ফাংশন
def send_usdt_trc20(to_address, amount):
    try:
        # আপনার TRC20 API ইমপ্লিমেন্টেশন
        # এখানে ডামি রেসপন্স দিচ্ছি
        import hashlib
        import time
        
        # টেস্টিং এর জন্য ডামি TX হ্যাশ
        tx_hash = hashlib.sha256(f"{to_address}{amount}{time.time()}".encode()).hexdigest()
        
        # সফল বলে ধরে নিচ্ছি
        return tx_hash, True
        
    except Exception as e:
        print(f"TRC20 Payment Error: {e}")
        return None, False


@app.route('/add_wallet', methods=['GET', 'POST'])
def add_wallet():
    if 'user' not in session:
        flash('প্লিজ প্রথমে লগইন করুন')
        return redirect(url_for('login'))
    
    user_id = session['user']['sub']
    cass_session = get_db()
    
    if request.method == 'POST':
        wallet_address = request.form.get('trc20_wallet', '').strip()
        
        # TRC20 ওয়ালেট অ্যাড্রেস ভ্যালিডেশন
        if not wallet_address:
            flash('ওয়ালেট অ্যাড্রেস দিন')
            return redirect(url_for('add_wallet'))
        
        # TRC20 অ্যাড্রেস ফরম্যাট চেক (T দিয়ে শুরু এবং 34 অক্ষর)
        if not wallet_address.startswith('T'):
            flash('ভালিড TRC20 অ্যাড্রেস হতে হবে "T" দিয়ে শুরু')
            return redirect(url_for('add_wallet'))
        
        if len(wallet_address) != 34:
            flash('TRC20 অ্যাড্রেস ৩৪ অক্ষরের হতে হবে')
            return redirect(url_for('add_wallet'))
        
        # শুধু অনুমোদিত ক্যারেক্টার চেক (A-Z, a-z, 0-9)
        import re
        if not re.match(r'^[A-Za-z0-9]+$', wallet_address):
            flash('TRC20 অ্যাড্রেসে শুধু লেটার ও নাম্বার থাকতে পারে')
            return redirect(url_for('add_wallet'))
        
        try:
            # ইউজার টেবিল আপডেট
            cass_session.execute("""
                UPDATE users 
                SET trc20_wallet = %s
                WHERE sub = %s
            """, (wallet_address, user_id))
            
            # আলাদা ওয়ালেট টেবিলেও সেভ করুন (ঐচ্ছিক)
            cass_session.execute("""
                INSERT INTO user_wallets (user_id, trc20_wallet, updated_date)
                VALUES (%s, %s, toTimestamp(now()))
            """, (user_id, wallet_address))
            
            flash('✅ TRC20 ওয়ালেট অ্যাড্রেস সফলভাবে যোগ করা হয়েছে')
            return redirect(url_for('current_earnings', user_id=user_id))
            
        except Exception as e:
            flash('ওয়ালেট অ্যাড্রেস সংরক্ষণে সমস্যা হয়েছে')
            print(f"Wallet add error: {e}")
            return redirect(url_for('add_wallet'))
    
    # GET রিকোয়েস্ট - ফর্ম দেখান
    # ইউজারের বর্তমান ওয়ালেট চেক করুন
    user_result = cass_session.execute("""
        SELECT name, trc20_wallet FROM users WHERE sub = %s
    """, (user_id,)).one()
    
    return render_template('add_wallet.html', user=user_result)

def start_webrtc():
    path = os.path.join(os.getcwd(), "cass5_server")
    subprocess.Popen([path])

start_webrtc()

def create_reset_token(email):
    token = secrets.token_urlsafe(32)
    expires_at = (datetime.utcnow() + timedelta(hours=1)).isoformat()

    cass_session = get_db()
    
    # পূর্বের টোকেন ডিলিট করে নতুন টোকেন সেভ
    cass_session.execute("""DELETE FROM password_resets WHERE email = %s""", (email,))
    cass_session.execute("""
        INSERT INTO password_resets (email, reset_token, expires_at) 
        VALUES (%s, %s, %s)
    """, (email, token, expires_at))  # 'token' → 'reset_token'

    return token

def manual_register_user(name, email, password):
    # ✅ ইমেইল ইউনিক কিনা চেক (ALLOW FILTERING যোগ)
    cass_session = get_db()
    email_result = cass_session.execute("""
        SELECT email FROM users WHERE email = %s ALLOW FILTERING
    """, (email,))
    if email_result.one():
        return False, "ইমেইল ইতিমধ্যে রেজিস্টার্ড"

    # সাব-আইডি জেনারেট
    sub = 'manual_' + secrets.token_hex(12)
    password_hash = generate_password_hash(password)

    # রেজিস্ট্রেশন ডেটা প্রস্তুত
    success = register_user(
        sub=sub,
        name=name,
        email=email,
        password_hash=password_hash
    )

    return (True, sub) if success else (False, "রেজিস্ট্রেশন ব্যর্থ")


def manual_login_user(email, password):
    cass_session = get_db()
    
    # ✅ ১. ইউজার তথ্য ফেচ করুন (ALLOW FILTERING যোগ)
    user_result = cass_session.execute("""
        SELECT sub, name, email, profile_picture_url, password_hash
        FROM users
        WHERE email = %s ALLOW FILTERING
    """, (email,))
    user = user_result.one()

    if not user:
        return False, "ইমেইল বা পাসওয়ার্ড ভুল"

    # ✅ ২. পাসওয়ার্ড যাচাই
    if not check_password_hash(user['password_hash'], password):
        return False, "ইমেইল বা পাসওয়ার্ড ভুল"

    # ✅ ৩. লগইন তথ্য আপডেট
    register_user(
        sub=user['sub'],
        name=user['name'],
        email=user['email'],
        picture_url=user['profile_picture_url']
    )

    return True, {
        'sub': user['sub'],
        'name': user['name'],
        'email': user['email'],
        'picture': user['profile_picture_url']
    }



# ========== নাম্বার ফরম্যাট করার ফিল্টার ==========
@app.template_filter('format_number')
def format_number_filter(value):
    try:
        value = int(value)
        if value >= 1000000:
            return f"{value/1000000:.1f}m"
        elif value >= 1000:
            return f"{value/1000:.1f}k"
        return str(value)
    except:
        return "0"
# ==============================================

@app.route('/like/short_video/<uuid:post_id>', methods=['POST'])
def like_short_video(post_id):
    if 'user' not in session:
        return jsonify({'error': 'login_required'}), 401

    user_id = session['user']['sub']
    cass_session = get_db()
    
    try:
        # লাইক চেক করুন
        like_result = cass_session.execute("""
            SELECT * FROM post_likes WHERE user_id = %s AND post_id = %s
        """, (user_id, post_id))
        already = like_result.one() is not None

        if already:
            # আনলাইক
            cass_session.execute("""
                DELETE FROM post_likes WHERE user_id = %s AND post_id = %s
            """, (user_id, post_id))
            cass_session.execute("""
                UPDATE post_counters SET likes = likes - 1 WHERE post_id = %s
            """, (post_id,))
        else:
            # লাইক
            cass_session.execute("""
                INSERT INTO post_likes (user_id, post_id, is_short_video) 
                VALUES (%s, %s, 1)
            """, (user_id, post_id))
            cass_session.execute("""
                UPDATE post_counters SET likes = likes + 1 WHERE post_id = %s
            """, (post_id,))

        # আপডেটেড লাইক কাউন্ট ফেরত
        likes_result = cass_session.execute("""
            SELECT likes FROM post_counters WHERE post_id = %s
        """, (post_id,))
        likes_row = likes_result.one()
        new_likes = likes_row['likes'] if likes_row else 0
        
        return jsonify({'success': True, 'likes': new_likes})
        
    except Exception as e:
        app.logger.error(f"Like error: {e}")
        return jsonify({'success': False, 'error': 'লাইক করতে সমস্যা হয়েছে'}), 500

@app.template_filter('timeago')
def timeago_filter(date):
    """Convert datetime to 'time ago' string (e.g., '2 hours ago')"""
    if not date:
        return ''
    
    # String হলে datetime এ convert করুন
    if isinstance(date, str):
        try:
            date = datetime.fromisoformat(date.replace('Z', '+00:00'))
        except:
            return date
    
    now = datetime.now(timezone.utc)
    if date.tzinfo is None:
        # timezone info না থাকলে utc ধরে নিন
        date = date.replace(tzinfo=timezone.utc)
    
    diff = now - date
    
    seconds = diff.total_seconds()
    
    if seconds < 60:
        return f"{int(seconds)} সেকেন্ড আগে"
    elif seconds < 3600:
        minutes = int(seconds // 60)
        return f"{minutes} মিনিট আগে"
    elif seconds < 86400:
        hours = int(seconds // 3600)
        return f"{hours} ঘন্টা আগে"
    elif seconds < 2592000:
        days = int(seconds // 86400)
        return f"{days} দিন আগে"
    elif seconds < 31536000:
        months = int(seconds // 2592000)
        return f"{months} মাস আগে"
    else:
        years = int(seconds // 31536000)
        return f"{years} বছর আগে"

@app.route('/manual_register', methods=['GET', 'POST'])
def manual_register():
    if request.method == 'POST':
        name = request.form.get('name')
        email = request.form.get('email')
        password = request.form.get('password')
        confirm_password = request.form.get('confirm_password')

        # ভ্যালিডেশন
        if not all([name, email, password, confirm_password]):
            flash('সব ফিল্ড পূরণ করুন', 'danger')
            return redirect(url_for('manual_register'))

        if password != confirm_password:
            flash('পাসওয়ার্ড মিলেনি', 'danger')
            return redirect(url_for('manual_register'))

        if len(password) < 8:
            flash('পাসওয়ার্ড অন্তত ৮ ক্যারেক্টার দীর্ঘ হতে হবে', 'danger')
            return redirect(url_for('manual_register'))

        # রেজিস্ট্রেশন
        success, result = manual_register_user(name, email, password)

        if success:
            # ডাটাবেজ থেকে প্রোফাইল ছবি নিন
            cass_session = get_db()
            user_result = cass_session.execute("""
                SELECT profile_picture_url FROM users WHERE sub = %s
            """, (result,)).one()
            
            session['user'] = {
                'sub': result,
                'email': email,
                'name': name,
                'picture': user_result['profile_picture_url'] if user_result else None
            }
            flash('রেজিস্ট্রেশন সফল!', 'success')
            return redirect(url_for('home'))
        else:
            flash(result, 'danger')
            return redirect(url_for('manual_register'))

    return render_template('manual_register.html')

@app.route('/manual_login', methods=['GET', 'POST'])
def manual_login():
    if request.method == 'POST':
        email = request.form.get('email')
        password = request.form.get('password')

        if not email or not password:
            flash('ইমেইল এবং পাসওয়ার্ড দিন', 'danger')
            return redirect(url_for('manual_login'))

        success, result = manual_login_user(email, password)

        if success:
            session['user'] = result
            flash('লগইন সফল!', 'success')
            return redirect(url_for('home'))
        else:
            flash(result, 'danger')
            return redirect(url_for('manual_login'))

    return render_template('manual_login.html')

# একটি temporary রুট তৈরি করুন (শুধু একবার চালানোর জন্য)
@app.route('/reset_db')
def reset_db():
    cass_session = get_db()
    if cass_session is None:
        return jsonify({'success': False, 'message': 'Database connection failed'}), 500

    # সব টেবিলের লিস্ট (init_db() এ যতগুলো আছে সব)
    all_tables = [
        # রুম রিলেটেড টেবিল
        'blocked_room_users',
        'seats_by_room', 
        'rooms',
        
        # পোস্ট রিলেটেড টেবিল
        'post_views',
        'post_likes',
        'comments',
        'post_counters',
        'posts',
        
        # ইউজার রিলেটেড টেবিল
        'user_wallets',
        'monthly_earnings',
        'user_snapshots',
        'notifications',
        'follows',
        'messages',
        'password_resets',
        
        # ইউজার টেবিল (সবশেষে)
        'users'
    ]

    dropped_tables = []
    failed_tables = []

    # উল্টো ক্রমে ড্রপ কর (যাতে ডিপেন্ডেন্সি ইস্যু না হয়)
    for table in reversed(all_tables):
        try:
            cass_session.execute(f"DROP TABLE IF EXISTS {table}")
            dropped_tables.append(table)
            print(f"✅ Dropped: {table}")
        except Exception as e:
            failed_tables.append({'table': table, 'error': str(e)})
            print(f"❌ Failed to drop {table}: {e}")

    # আবার init_db() চালিয়ে সব টেবিল রিক্রিয়েট কর
    try:
        init_db()
        print("\n✅ Database reinitialized successfully!")
    except Exception as e:
        return jsonify({
            'success': False,
            'message': f'Failed to reinitialize database: {str(e)}',
            'dropped_tables': dropped_tables,
            'failed_tables': failed_tables
        }), 500

    return jsonify({
        'success': True,
        'message': f'✅ Database полностью сброшен! Dropped {len(dropped_tables)} tables, recreated all.',
        'dropped_tables': dropped_tables,
        'total_tables': len(all_tables),
        'failed_tables': failed_tables if failed_tables else None
    })


@app.route('/forgot_password', methods=['GET', 'POST'])
def forgot_password():
    if request.method == 'POST':
        email = request.form.get('email')
        if not email:
            flash('ইমেইল এড্রেস দিন', 'danger')
            return render_template('forgot_password.html')

        # ✅ ইমেইলটি ডাটাবেজে আছে কিনা চেক (ALLOW FILTERING যোগ)
        cass_session = get_db()
        email_result = cass_session.execute("""
            SELECT email FROM users WHERE email = %s ALLOW FILTERING
        """, (email,))
        user_exists = email_result.one() is not None

        if user_exists:
            if send_password_reset_email(email):
                flash('পাসওয়ার্ড রিসেট লিংক আপনার ইমেইলে পাঠানো হয়েছে', 'success')
            else:
                flash('ইমেইল পাঠাতে সমস্যা হয়েছে, পরে আবার চেষ্টা করুন', 'danger')
        else:
            flash('এই ইমেইলে কোনো অ্যাকাউন্ট নেই', 'danger')

        return redirect(url_for('forgot_password'))

    return render_template('forgot_password.html')

@app.route('/reset_password/<token>', methods=['GET', 'POST'])
def reset_password(token):
    from datetime import datetime, timezone
    
    email = verify_reset_token(token)
    if not email:
        flash('অবৈধ বা মেয়াদোত্তীর্ণ টোকেন', 'danger')
        return redirect(url_for('forgot_password'))

    if request.method == 'POST':
        password = request.form.get('password')
        confirm_password = request.form.get('confirm_password')

        if password != confirm_password:
            flash('পাসওয়ার্ড মিলেনি', 'danger')
            return render_template('reset_password.html', token=token)

        if len(password) < 8:
            flash('পাসওয়ার্ড অন্তত ৮ ক্যারেক্টার দীর্ঘ হতে হবে', 'danger')
            return render_template('reset_password.html', token=token)

        cass_session = get_db()

        try:
            # প্রথমে email দিয়ে sub বের করুন
            user_result = cass_session.execute("""
                SELECT sub FROM users WHERE email = %s ALLOW FILTERING
            """, (email,))
            user = user_result.one()

            if not user:
                flash('ইউজার খুঁজে পাওয়া যায়নি!', 'danger')
                return redirect(url_for('forgot_password'))

            # তারপর sub দিয়ে UPDATE করুন (PRIMARY KEY ব্যবহার করে)
            password_hash = generate_password_hash(password)
            cass_session.execute("""
                UPDATE users SET password_hash = %s WHERE sub = %s
            """, (password_hash, user['sub']))

            # টোকেন ডিলিট
            cass_session.execute("""DELETE FROM password_resets WHERE email = %s""", (email,))

            flash('আপনার পাসওয়ার্ড সফলভাবে পরিবর্তন করা হয়েছে! লগইন করুন', 'success')
            return redirect(url_for('manual_login'))

        except Exception as e:
            print(f"Error resetting password: {e}")
            flash('পাসওয়ার্ড পরিবর্তন করতে সমস্যা হয়েছে! অনুগ্রহ করে আবার চেষ্টা করুন।', 'danger')
            return render_template('reset_password.html', token=token)

    # GET রিকোয়েস্টের জন্য পাসওয়ার্ড রিসেট ফর্ম দেখান
    return render_template('reset_password.html', token=token)

@app.route('/my_profile')
def my_profile():
    if 'user' not in session:
        return redirect(url_for('login'))

    user = session['user']
    current_user_id = user['sub']  # বর্তমান ইউজারের আইডি
    cass_session = get_db()

    # ✅ ১. ইউজারের তথ্য (নিজের প্রোফাইল)
    user_result = cass_session.execute("""
        SELECT sub, name, email, profile_picture_url, username
        FROM users
        WHERE sub = %s
    """, (current_user_id,))
    user_data = user_result.one()

    if not user_data:
        # যদি ইউজারের ডাটা না পাওয়া যায়, তাহলে সেশন থেকে ডাটা ইউজ করুন
        user_data = {
            'sub': user['sub'],
            'name': user['name'],
            'email': user['email'],
            'profile_picture_url': user.get('profile_picture_url', ''),
            'username': user.get('username', user['name'])
        }
    else:
        # Cassandra রো থেকে ডাটা ডিকশনারিতে কনভার্ট
        user_data = {
            'sub': user_data['sub'],
            'name': user_data['name'],
            'email': user_data['email'],
            'profile_picture_url': user_data['profile_picture_url'],
            'username': user_data['username'] or user_data['name']
        }

    # ✅ ২. ইউজারের পোস্ট আইডি বের করুন
    posts_result = cass_session.execute("""
        SELECT id FROM posts
        WHERE user_id = %s
        ALLOW FILTERING
    """, (current_user_id,))

    posts_list = list(posts_result)
    posts_list.sort(key=lambda x: x['id'], reverse=True)

    posts = []
    for post in posts_list:
        post_id = post['id']

        # ✅ ৩. পোস্টের মেটাডাটা আলাদা কোয়েরি
        post_data = cass_session.execute("""
            SELECT title, description, filename, thumbnail, video_data, thumbnail_data
            FROM posts WHERE id = %s
        """, (post_id,)).one()

        if not post_data:
            continue

        # ✅ ৪. post_counters থেকে likes ও view_count
        counter = cass_session.execute("""
            SELECT likes, view_count FROM post_counters WHERE post_id = %s
        """, (post_id,)).one()

        likes = counter['likes'] if counter else 0
        view_count = counter['view_count'] if counter else 0

        # ✅ ৫. কমেন্ট লিস্ট উইথ রিপ্লাই
        comments = get_comments_with_replies(post_id)

        # ✅ ৬. লাইক চেক করুন
        liked = False
        try:
            like_result = cass_session.execute("""
                SELECT * FROM post_likes WHERE user_id = %s AND post_id = %s
            """, (current_user_id, post_id))
            liked = like_result.one() is not None
        except:
            pass

        # ✅ ৭. মিডিয়া আছে কিনা চেক (নতুন ফিল্ড)
        has_media = post_data.get('video_data') is not None or post_data.get('thumbnail_data') is not None

        posts.append({
            'id': post_id,
            'title': post_data['title'],
            'description': post_data['description'],
            'filename': post_data['filename'],        # পুরনো পোস্টের জন্য
            'thumbnail': post_data['thumbnail'],      # পুরনো পোস্টের জন্য
            'likes': likes,
            'view_count': view_count,
            'comments': comments,
            'profile_picture_url': user_data['profile_picture_url'],
            'username': user_data['username'] or user_data['name'],
            'liked': liked,
            'has_media': has_media   # ✅ এই ফিল্ড HTML-এ লাগবে
        })

    return render_template('my_profile.html',
    user=user_data,
    posts=posts,
    current_user_data={
        'id': session.get('user', {}).get('sub'),
        'name': session.get('user', {}).get('name', ''),
        'username': session.get('user', {}).get('username', ''),
        'profile_picture_url': session.get('user', {}).get('profile_picture_url', ''),
        'is_authenticated': bool(session.get('user'))
    }
)

@app.route('/feed')
def feed():
    if 'user' not in session:
        return redirect(url_for('login'))

    user_id = session['user']['sub']  # বর্তমান ইউজার
    cass_session = get_db()
    feed_data = []

    try:
        # ✅ ১) যাদের ফলো করেছি
        follows_result = cass_session.execute("""
            SELECT followed_id FROM follows WHERE follower_id = %s
        """, (user_id,))
        followed = [row['followed_id'] for row in follows_result]

        # ফলো করা ইউজার না থাকলে খালি ফিড দেখান
        if not followed:
            return render_template('feed.html', feed_data=[])

    except Exception as e:
        print(f"Error fetching follows: {e}")
        return render_template('feed.html', feed_data=[])

    for fid in followed:
        try:
            # ✅ ২) ইউজারের প্রোফাইল ডেটা
            user_result = cass_session.execute("""
                SELECT sub, name, profile_picture_url, username
                FROM users
                WHERE sub = %s
            """, (fid,))
            u = user_result.one()
            if not u:
                continue

            user_info = {
                'sub': u['sub'],
                'name': u.get('name', 'Unknown User'),
                'avatar': u.get('profile_picture_url', '/static/default-avatar.png'),
                'username': u.get('username') or u.get('name', 'Unknown User')
            }

            # ✅ ৩) ওই ইউজারের পোস্ট আইডি বের করুন
            posts_result = cass_session.execute("""
                SELECT id FROM posts WHERE user_id = %s ALLOW FILTERING
            """, (fid,))

            posts = []
            for row in posts_result:
                pid = row['id']

                # ✅ ৪) পোস্টের সম্পূর্ণ ডাটা (BLOB সহ)
                p = cass_session.execute("""
                    SELECT title, description, filename, thumbnail, 
                           video_data, thumbnail_data 
                    FROM posts WHERE id = %s
                """, (pid,)).one()

                if not p:
                    continue

                # ✅ ৫) post_counters থেকে likes ও view_count
                counter = cass_session.execute("""
                    SELECT likes, view_count FROM post_counters WHERE post_id = %s
                """, (pid,)).one()

                likes = counter['likes'] if counter else 0
                views = counter['view_count'] if counter else 0

                # ✅ ৬) কমেন্ট লিস্ট উইথ রিপ্লাই
                comments = get_comments_with_replies(pid)

                # ✅ ৭) লাইক চেক
                liked = False
                try:
                    like_result = cass_session.execute("""
                        SELECT * FROM post_likes WHERE user_id = %s AND post_id = %s
                    """, (user_id, pid))
                    liked = like_result.one() is not None
                except Exception as e:
                    print(f"Like check error for post {pid}: {e}")

                # ✅ ৮) মিডিয়া আছে কিনা চেক (নতুন ফিল্ড)
                has_media = p.get('video_data') is not None or p.get('thumbnail_data') is not None

                # ✅ ৯) পোস্ট ডাটা তৈরি
                posts.append({
                    'id': pid,
                    'user_id': fid,
                    'title': p.get('title', 'Untitled'),
                    'description': p.get('description', ''),
                    'filename': p.get('filename', ''),
                    'thumbnail': p.get('thumbnail', '/static/default-thumbnail.jpg'),
                    'likes': likes,
                    'view_count': views,
                    'comments': comments,
                    'avatar': user_info['avatar'],
                    'username': user_info['username'],
                    'name': user_info['name'],
                    'liked': liked,
                    'has_media': has_media,  # ✅ এই ফিল্ড HTML-এ লাগবে
                    'timestamp': pid
                })

            # ✅ Python-এ সাজান (id DESC)
            if posts:
                posts.sort(key=lambda x: x['id'], reverse=True)
                feed_data.append({
                    'user': user_info,
                    'posts': posts
                })

        except Exception as e:
            print(f"Error processing user {fid}: {e}")
            continue

    return render_template('feed.html', 
        feed_data=feed_data,
        current_user_data={
            'id': session.get('user', {}).get('sub'),
            'name': session.get('user', {}).get('name', ''),
            'username': session.get('user', {}).get('username', ''),
            'profile_picture_url': session.get('user', {}).get('profile_picture_url', ''),
            'is_authenticated': bool(session.get('user'))
        }
    )

@app.route('/main')
def main():
    if 'user' not in session:
        return redirect(url_for('login'))

    user = session['user']
    cass_session = get_db()

    # ✅ ১. ইউজারের পোস্ট আইডি বের করুন
    posts_result = cass_session.execute("""
        SELECT id FROM posts WHERE user_id = %s ALLOW FILTERING
    """, (user['sub'],))

    post_ids = [row['id'] for row in posts_result]
    post_ids.sort(reverse=True)

    post_list = []
    for pid in post_ids:
        # ✅ ২. পোস্টের সম্পূর্ণ ডাটা (BLOB সহ)
        p = cass_session.execute("""
            SELECT title, description, filename, thumbnail, 
                   video_data, thumbnail_data 
            FROM posts WHERE id = %s
        """, (pid,)).one()

        if not p:
            continue

        # ✅ ৩. post_counters থেকে likes ও view_count
        counter = cass_session.execute("""
            SELECT likes, view_count FROM post_counters WHERE post_id = %s
        """, (pid,)).one()

        likes = counter['likes'] if counter else 0
        views = counter['view_count'] if counter else 0

        # ✅ ৪. কমেন্ট লিস্ট উইথ রিপ্লাই
        comments = get_comments_with_replies(pid)

        # ✅ ৫. লাইক চেক করুন (নিজের পোস্টের জন্য)
        liked = False
        try:
            like_result = cass_session.execute("""
                SELECT * FROM post_likes WHERE user_id = %s AND post_id = %s
            """, (user['sub'], pid))
            liked = like_result.one() is not None
        except:
            pass

        # ✅ ৬. মিডিয়া আছে কিনা চেক (নতুন ফিল্ড)
        has_media = p.get('video_data') is not None or p.get('thumbnail_data') is not None

        post_list.append({
            'id': pid,
            'title': p['title'],
            'description': p['description'],
            'thumbnail': p['thumbnail'],
            'filename': p['filename'],
            'likes': likes,
            'view_count': views,
            'comments': comments,
            'liked': liked,
            'has_media': has_media  # ✅ এই ফিল্ড HTML-এ লাগবে
        })

    return render_template('main.html', 
        user=user, 
        posts=post_list,
        current_user_data={
            'id': session.get('user', {}).get('sub'),
            'name': session.get('user', {}).get('name', ''),
            'username': session.get('user', {}).get('username', ''),
            'profile_picture_url': session.get('user', {}).get('profile_picture_url', ''),
            'is_authenticated': bool(session.get('user'))
        }
    )

@app.route('/user/<user_id>')
def view_user_profile(user_id):
    cass_session = get_db()

    # ✅ ১. ইউজারের তথ্য
    user_result = cass_session.execute("""
        SELECT sub, name, email, profile_picture_url, username
        FROM users
        WHERE sub = %s
    """, (user_id,))
    user = user_result.one()
    if not user:
        abort(404)

    # ✅ বর্তমান ইউজার (যদি লগইন করা থাকে) - লাইক চেক করার জন্য
    current_user_id = None
    if 'user' in session and session['user'] and 'sub' in session['user']:
        current_user_id = session['user']['sub']

    # ✅ ২. ইউজারের পোস্ট আইডি বের করুন
    posts_result = cass_session.execute("""
        SELECT id FROM posts
        WHERE user_id = %s
        ALLOW FILTERING
    """, (user_id,))

    posts_list = list(posts_result)
    posts_list.sort(key=lambda x: x['id'], reverse=True)

    posts = []
    for post in posts_list:
        post_id = post['id']

        # ✅ ৩. পোস্টের সম্পূর্ণ ডাটা (BLOB সহ)
        post_data = cass_session.execute("""
            SELECT title, description, filename, thumbnail, 
                   video_data, thumbnail_data 
            FROM posts WHERE id = %s
        """, (post_id,)).one()

        if not post_data:
            continue

        # ✅ ৪. post_counters থেকে likes ও view_count
        counter = cass_session.execute("""
            SELECT likes, view_count FROM post_counters WHERE post_id = %s
        """, (post_id,)).one()

        likes = counter['likes'] if counter else 0
        view_count = counter['view_count'] if counter else 0

        # ✅ ৫. কমেন্ট লিস্ট উইথ রিপ্লাই
        comments = get_comments_with_replies(post_id)

        # ✅ ৬. লাইক চেক করুন (যদি বর্তমান ইউজার লগইন করা থাকে)
        liked = False
        if current_user_id:
            try:
                like_result = cass_session.execute("""
                    SELECT * FROM post_likes WHERE user_id = %s AND post_id = %s
                """, (current_user_id, post_id))
                liked = like_result.one() is not None
            except:
                pass

        # ✅ ৭. মিডিয়া আছে কিনা চেক (নতুন ফিল্ড)
        has_media = post_data.get('video_data') is not None or post_data.get('thumbnail_data') is not None

        posts.append({
            'id': post_id,
            'title': post_data['title'],
            'description': post_data['description'],
            'filename': post_data['filename'],
            'thumbnail': post_data['thumbnail'],
            'likes': likes,
            'view_count': view_count,
            'comments': comments,
            'profile_picture_url': user['profile_picture_url'],
            'username': user['username'] or user['name'],
            'liked': liked,
            'has_media': has_media  # ✅ এই ফিল্ড HTML-এ লাগবে
        })

    return render_template('user_profile.html',
        user={
            'sub': user['sub'],
            'name': user['name'],
            'email': user['email'],
            'profile_picture_url': user['profile_picture_url'],
            'username': user['username'] or user['name']
        },
        posts=posts,
        current_user_data={
            'id': session.get('user', {}).get('sub'),
            'name': session.get('user', {}).get('name', ''),
            'username': session.get('user', {}).get('username', ''),
            'profile_picture_url': session.get('user', {}).get('profile_picture_url', ''),
            'is_authenticated': bool(session.get('user'))
        }
    )

@app.route('/user1/<user_id>')
def view_user_profile1(user_id):
    cass_session = get_db()
    
    # ✅ ১. ইউজারের তথ্য
    user_result = cass_session.execute("""
        SELECT sub, name, email, profile_picture_url
        FROM users
        WHERE sub = %s
    """, (user_id,))
    user = user_result.one()
    if not user:
        abort(404)

    # ✅ বর্তমান ইউজার (যদি লগইন করা থাকে) - লাইক চেক করার জন্য
    current_user_id = None
    if 'user' in session and session['user'] and 'sub' in session['user']:
        current_user_id = session['user']['sub']

    # ✅ ২. ইউজারের পোস্ট আইডি বের করুন
    posts_result = cass_session.execute("""
        SELECT id FROM posts
        WHERE user_id = %s
        ALLOW FILTERING
    """, (user_id,))

    posts_list = list(posts_result)
    posts_list.sort(key=lambda x: x['id'], reverse=True)

    posts = []
    for post in posts_list:
        post_id = post['id']
        
        # ✅ ৩. পোস্টের মেটাডাটা আলাদা কোয়েরি
        post_data = cass_session.execute("""
            SELECT title, description, filename, thumbnail
            FROM posts WHERE id = %s
        """, (post_id,)).one()
        
        if not post_data:
            continue
        
        # ✅ ৪. post_counters থেকে likes ও view_count
        counter = cass_session.execute("""
            SELECT likes, view_count FROM post_counters WHERE post_id = %s
        """, (post_id,)).one()
        
        likes = counter['likes'] if counter else 0
        view_count = counter['view_count'] if counter else 0
        
        # ✅ ৫. কমেন্ট লিস্ট উইথ রিপ্লাই (এটাই মূল ফিক্স)
        comments = get_comments_with_replies(post_id)

        # ✅ ৬. লাইক চেক করুন (যদি বর্তমান ইউজার লগইন করা থাকে)
        liked = False
        if current_user_id:
            try:
                like_result = cass_session.execute("""
                    SELECT * FROM post_likes WHERE user_id = %s AND post_id = %s
                """, (current_user_id, post_id))
                liked = like_result.one() is not None
            except:
                pass

        posts.append({
            'id': post_id,
            'title': post_data['title'],
            'description': post_data['description'],
            'filename': post_data['filename'],
            'thumbnail': post_data['thumbnail'],
            'likes': likes,
            'view_count': view_count,
            'comments': comments,  # ✅ কমেন্ট লিস্ট (রিপ্লাই সহ)
            'profile_picture_url': user['profile_picture_url'],
            'username': user['name'],
            'liked': liked
        })

    return render_template('user_profile1.html', user=user, posts=posts)

@app.route('/api/search')
def api_search():
    query = request.args.get('query', '').strip().lower()
    if not query:
        return jsonify({'posts': [], 'users': [], 'message': 'empty query'})

    cass_session = get_db()
    
    # ✅ ১. পোস্ট সার্চ (ALLOW FILTERING ইতিমধ্যে আছে)
    posts_result = cass_session.execute("""
        SELECT * FROM posts 
        WHERE title LIKE %s 
        ALLOW FILTERING
    """, (f'%{query}%',))
    
    # ✅ ২. ইউজার সার্চ (ALLOW FILTERING ইতিমধ্যে আছে)
    users_result = cass_session.execute("""
        SELECT sub, name, email, profile_picture_url, username
        FROM users 
        WHERE name LIKE %s OR email LIKE %s
        ALLOW FILTERING
    """, (f'%{query}%', f'%{query}%'))
    
    # ✅ ৩. ফলাফল লিস্টে কনভার্ট
    posts = [dict(row) for row in posts_result]
    users = [dict(row) for row in users_result]

    return jsonify({
        'posts': posts,
        'users': users,
        'message': 'success'
    })

@app.route('/chat/<user_id>')
def chat(user_id):
    if 'user' not in session:
        return redirect(url_for('login'))

    current_user_id = session['user']['sub']  # ✅ consistent নাম
    cass_session = get_db()

    # ✅ ১) রিসিভারের তথ্য
    user_result = cass_session.execute("""
        SELECT sub, name, profile_picture_url AS avatar FROM users WHERE sub = %s
    """, (user_id,))
    u = user_result.one()
    if not u:
        abort(404)

    user = {
        'sub': u['sub'],
        'name': u['name'],
        'avatar': u['avatar']
    }

    # ✅ ২) মেসেজগুলো ফেচ
    messages_result = cass_session.execute("""
        SELECT sender_id, receiver_id, message, file_path, timestamp
        FROM messages
        WHERE (sender_id = %s AND receiver_id = %s)
           OR (sender_id = %s AND receiver_id = %s)
        ALLOW FILTERING
    """, (current_user_id, user_id, user_id, current_user_id))

    # ✅ Python-এ সাজান
    messages_list = list(messages_result)
    messages_list.sort(key=lambda x: x['timestamp'])  # timestamp ASC

    # ✅ ৩) প্রতিটি মেসেজের জন্য সেন্ডারের তথ্য
    messages = []
    for m in messages_list:
        sender_result = cass_session.execute("""
            SELECT name, profile_picture_url FROM users WHERE sub = %s
        """, (m['sender_id'],))
        sender = sender_result.one()

        messages.append({
            'sender_id': m['sender_id'],
            'receiver_id': m['receiver_id'],
            'message': m['message'],
            'file_path': m['file_path'],
            'timestamp': m['timestamp'],
            'sender_name': sender['name'] if sender else None,
            'avatar': sender['profile_picture_url'] if sender else None
        })

    return render_template('chat.html',
        user=user,
        messages=messages,
        current_user=current_user_id,  # ✅ consistent variable
        current_user_data={
            'id': session.get('user', {}).get('sub'),
            'name': session.get('user', {}).get('name', ''),
            'username': session.get('user', {}).get('username', ''),
            'profile_picture_url': session.get('user', {}).get('profile_picture_url', ''),
            'is_authenticated': bool(session.get('user'))
        }
    )

# app.py (Message List Route)
@app.route('/messages')
def messagelist():
    if 'user' not in session:
        return redirect(url_for('login'))

    current_user = session['user']['sub']
    cass_session = get_db()

    # ✅ DISTINCT বাদ দিয়ে কোয়েরি করুন (Cassandra-তে DISTINCT + WHERE কাজ করে না)
    # sender হিসেবে যাদের মেসেজ পাঠিয়েছেন
    try:
        sent_result = cass_session.execute("""
            SELECT receiver_id FROM messages WHERE sender_id = %s ALLOW FILTERING
        """, (current_user,))
        sent_users = set()
        for row in sent_result:
            if row.get('receiver_id'):
                sent_users.add(row['receiver_id'])
    except Exception as e:
        print(f"Error fetching sent messages: {e}")
        sent_users = set()
    
    # receiver হিসেবে যাদের কাছ থেকে মেসেজ পেয়েছেন
    try:
        received_result = cass_session.execute("""
            SELECT sender_id FROM messages WHERE receiver_id = %s ALLOW FILTERING
        """, (current_user,))
        received_users = set()
        for row in received_result:
            if row.get('sender_id'):
                received_users.add(row['sender_id'])
    except Exception as e:
        print(f"Error fetching received messages: {e}")
        received_users = set()
    
    # ✅ সব ইউনিক ইউজার আইডি একসাথে করুন
    all_user_ids = sent_users.union(received_users)
    
    # ✅ প্রতিটি ইউজারের তথ্য আলাদা করে আনুন
    users = []
    for uid in all_user_ids:
        try:
            user_result = cass_session.execute("""
                SELECT sub, name, profile_picture_url FROM users WHERE sub = %s
            """, (uid,))
            user = user_result.one()
            if user:
                # প্রোফাইল ছবির জন্য ডিফল্ট হ্যান্ডলিং
                profile_pic = user.get('profile_picture_url')
                
                users.append({
                    'sub': user['sub'],
                    'name': user.get('name', 'Unknown User'),
                    'avatar': profile_pic
                })
        except Exception as e:
            print(f"Error fetching user {uid}: {e}")
            continue

    return render_template('messagelist.html', 
        users=users,
        current_user_data={
            'id': session.get('user', {}).get('sub'),
            'name': session.get('user', {}).get('name', ''),
            'username': session.get('user', {}).get('username', ''),
            'profile_picture_url': session.get('user', {}).get('profile_picture_url', ''),
            'is_authenticated': bool(session.get('user'))
        }
    )

def get_comments(post_id):
    """
    একটি নির্দিষ্ট পোস্টের সব কমেন্ট এবং তাদের ইউজারের তথ্য রিটার্ন করে
    টাইমস্ট্যাম্প অনুসারে সাজানো (নতুনেস্ট প্রথমে)
    """
    cass_session = get_db()
    
    if not post_id:
        return []
    
    try:
        # ✅ 1. প্রথমে সব কমেন্ট বের করুন (ORDER BY বাদ, পরে Python-এ সাজাবেন)
        comments_result = cass_session.execute("""
            SELECT * FROM comments WHERE post_id = %s ALLOW FILTERING
        """, (post_id,))
        
        comments_list = list(comments_result)
        if not comments_list:
            return []
        
        # ✅ 2. কমেন্টের সব ইউজার আইডি সংগ্রহ করুন
        user_ids = set()
        for comment in comments_list:
            if comment.get('user_id'):
                user_ids.add(comment['user_id'])
        
        # ✅ 3. একবারে সব ইউজারের তথ্য আনে
        users_cache = {}
        for uid in user_ids:
            try:
                user_result = cass_session.execute("""
                    SELECT name, profile_picture_url FROM users WHERE sub = %s
                """, (uid,))
                user = user_result.one()
                if user:
                    users_cache[uid] = {
                        'name': user.get('name', 'Unknown User'),
                        'profile_picture_url': user.get('profile_picture_url')
                    }
                else:
                    users_cache[uid] = {
                        'name': 'Unknown User',
                        'profile_picture_url': None
                    }
            except Exception as e:
                print(f"Error fetching user {uid}: {e}")
                users_cache[uid] = {
                    'name': 'Unknown User',
                    'profile_picture_url': None
                }
        
        # ✅ 4. কমেন্ট ডিকশনারিতে ইউজার তথ্য যোগ করুন
        comments = []
        for comment in comments_list:
            try:
                comment_dict = dict(comment)
                user_id = comment_dict.get('user_id', '')
                
                user_info = users_cache.get(user_id, {
                    'name': 'Unknown User',
                    'profile_picture_url': None
                })
                
                comment_dict['username'] = user_info['name']
                comment_dict['profile_picture_url'] = user_info['profile_picture_url']
                
                # ✅ টাইমস্ট্যাম্প ফরম্যাট (যদি থাকে)
                if 'timestamp' in comment_dict and comment_dict['timestamp']:
                    try:
                        if isinstance(comment_dict['timestamp'], datetime):
                            comment_dict['timestamp'] = comment_dict['timestamp'].isoformat()
                    except:
                        pass
                
                comments.append(comment_dict)
                
            except Exception as e:
                print(f"Error processing comment: {e}")
                continue
        
        # ✅ 5. টাইমস্ট্যাম্প অনুসারে সাজান (নতুনেস্ট প্রথমে)
        # যদি timestamp না থাকে, তাহলে id দিয়ে সাজান
        if comments and comments[0].get('timestamp'):
            comments.sort(key=lambda x: x.get('timestamp', ''), reverse=True)
        else:
            comments.sort(key=lambda x: x.get('id', ''), reverse=True)
        
        return comments
        
    except Exception as e:
        print(f"Error fetching comments for post {post_id}: {e}")
        return []


def verify_reset_token(token):
    cass_session = get_db()
    
    # ✅ ALLOW FILTERING যোগ
    result = cass_session.execute("""
        SELECT email, expires_at FROM password_resets WHERE reset_token = %s ALLOW FILTERING
    """, (token,))
    row = result.one()

    if not row:
        return None

    email = row['email']
    expires_at = row['expires_at']
    
    if datetime.utcnow() > datetime.fromisoformat(expires_at):
        return None

    return email


@app.route('/privacy')
def privacy_policy():
    return render_template('privacy_policy.html')

@app.route('/terms')
def terms():
    return render_template('terms.html')

@app.route('/short_videos')
def short_videos():
    cass_session = get_db()

    try:
        # ✅ সব শর্ট ভিডিও পোস্ট বের করুন
        posts_rows = cass_session.execute("""
            SELECT id, user_id, title, filename, thumbnail, 
                   video_data, thumbnail_data, is_short_video
            FROM posts
            WHERE is_short_video = 1
            ALLOW FILTERING
        """)

        posts_list = list(posts_rows)
        posts_list.sort(key=lambda x: x.get('id', uuid.uuid4()), reverse=True)
    except Exception as e:
        print(f"Error fetching short videos: {e}")
        return render_template('short_videos.html', shorts=[])

    videos = []
    current_user = session.get('user', {}).get('sub')

    for post in posts_list:
        try:
            post_id = post.get('id')
            if not post_id:
                continue

            # ✅ ইউজারের তথ্য
            username = "Unknown User"
            profile_pic = None
            if post.get('user_id'):
                try:
                    user_rows = cass_session.execute("""
                        SELECT name, profile_picture_url FROM users WHERE sub = %s
                    """, (post['user_id'],))
                    user = user_rows.one()
                    if user:
                        username = user.get('name') or "Unknown User"
                        profile_pic = user.get('profile_picture_url')
                except Exception as e:
                    print(f"Error fetching user for post {post_id}: {e}")

            # ✅ লাইক চেক
            is_liked = False
            if current_user:
                try:
                    like_rows = cass_session.execute("""
                        SELECT * FROM post_likes WHERE user_id = %s AND post_id = %s
                    """, (current_user, post_id))
                    is_liked = like_rows.one() is not None
                except Exception as e:
                    print(f"Error checking like for post {post_id}: {e}")

            # ✅ post_counters থেকে likes ও view_count
            counter = cass_session.execute("""
                SELECT likes, view_count FROM post_counters WHERE post_id = %s
            """, (post_id,)).one()
            likes = counter['likes'] if counter else 0
            view_count = counter['view_count'] if counter else 0

            # ✅ কমেন্ট লিস্ট
            comments = get_comments_with_replies(post_id)

            # ✅ মিডিয়া আছে কিনা চেক (BLOB ডাটা)
            has_media = post.get('video_data') is not None or post.get('thumbnail_data') is not None

            # ✅ ভিডিও ডাটা অ্যাপেন্ড
            videos.append({
                'id': post_id,
                'user_id': post.get('user_id', ''),
                'title': post.get('title', 'Untitled'),
                'filename': post.get('filename', ''),
                'thumbnail': post.get('thumbnail', ''),
                'likes': likes,
                'view_count': view_count,
                'username': username,
                'profile_picture_url': profile_pic,
                'comments': comments,
                'is_liked': is_liked,
                'has_media': has_media  # ✅ এই ফিল্ড HTML-এ লাগবে
            })
        except Exception as e:
            print(f"Error processing short video post {post.get('id')}: {e}")
            continue

    return render_template('short_videos.html', 
                      shorts=videos,
                      current_user_data={
                          'id': session.get('user', {}).get('sub'),
                          'name': session.get('user', {}).get('name', ''),
                          'username': session.get('user', {}).get('username', ''),
                          'profile_picture_url': session.get('user', {}).get('profile_picture_url', ''),
                          'is_authenticated': bool(session.get('user'))
                      })

def get_comments_for_short_video(post_id):
    """শর্ট ভিডিওর জন্য কমেন্ট লিস্ট (ইউজার তথ্য সহ)"""
    cass_session = get_db()
    
    if not post_id:
        return []
    
    try:
        comments_result = cass_session.execute("""
            SELECT * FROM comments WHERE post_id = %s ALLOW FILTERING
        """, (post_id,))
        
        comments_list = list(comments_result)
        if not comments_list:
            return []
        
        # কমেন্টের ইউজার আইডি সংগ্রহ
        user_ids = set()
        for comment in comments_list:
            if comment.get('user_id'):
                user_ids.add(comment['user_id'])
        
        # ইউজার তথ্য ক্যাশ
        users_cache = {}
        for uid in user_ids:
            try:
                user_result = cass_session.execute("""
                    SELECT name, profile_picture_url FROM users WHERE sub = %s
                """, (uid,))
                user = user_result.one()
                if user:
                    users_cache[uid] = {
                        'name': user.get('name', 'Unknown User'),
                        'profile_picture_url': user.get('profile_picture_url')
                    }
                else:
                    users_cache[uid] = {
                        'name': 'Unknown User',
                        'profile_picture_url': None
                    }
            except Exception as e:
                print(f"Error fetching user {uid}: {e}")
                users_cache[uid] = {
                    'name': 'Unknown User',
                    'profile_picture_url': None
                }
        
        # কমেন্টে ইউজার তথ্য যোগ
        comments = []
        for comment in comments_list:
            comment_dict = dict(comment)
            user_id = comment_dict.get('user_id', '')
            user_info = users_cache.get(user_id, {
                'name': 'Unknown User',
                'profile_picture_url': None
            })
            
            comment_dict['username'] = user_info['name']
            comment_dict['profile_picture_url'] = user_info['profile_picture_url']
            comments.append(comment_dict)
        
        # টাইমস্ট্যাম্প অনুসারে সাজান (নতুনেস্ট প্রথমে)
        comments.sort(key=lambda x: x.get('id', ''), reverse=True)
        return comments
        
    except Exception as e:
        print(f"Error fetching comments for post {post_id}: {e}")
        return []

@app.route('/upload_short_video_form')
def upload_short_video_form():
    return render_template('upload_short_video_form.html')

@app.route('/admin')
def admin():
    posts = get_posts()
    return render_template('admin.html', posts=posts)

# Delete a specific post
@app.route('/admin/delete_post/<uuid:post_id>', methods=['POST'])
def admin_delete_post(post_id):
    cass_session = get_db()  # ✅ ভেরিয়েবল নাম consistent
    cass_session.execute("""DELETE FROM posts WHERE id = %s""", (post_id,))
    flash('Post deleted successfully', 'success')  # ✅ looks বাদ
    return redirect(url_for('admin'))

# Delete a user (and cascade delete via FK)
@app.route('/admin/delete_user/<user_id>', methods=['POST'])
def admin_delete_user(user_id):
    cass_session = get_db()
    cass_session.execute("""DELETE FROM users WHERE sub = %s""", (user_id,))
    flash('User and their posts deleted', 'success')
    return redirect(url_for('admin'))

@app.route('/admin/user_info/<user_id>')
def admin_user_info(user_id):
    import json
    cass_session = get_db()   # Cassandra session
    rows = cass_session.execute("""SELECT * FROM users WHERE sub = %s""", (user_id,))
    row = rows.one()     # একটি মাত্র রো
    if not row:
        return "User not found", 404
    user = dict(row)     # dict_factory সক্রিয় থাকলে সরাসরি dict, নতুবা row._asdict()

    if row is None:
        return "User not found", 404

    user = dict(row)

    # None হলে list বানিয়ে দাও (সেইফ)
    for key in user:
        val = user[key]
        if val is None:
            user[key] = []
        elif isinstance(val, str):
            try:
                parsed = json.loads(val)
                if isinstance(parsed, (list, dict)):
                    user[key] = parsed
            except:
                pass

    return render_template('admin_user_info.html', user=user)

def get_user_by_id(user_id):
    """Helper function to get user details by ID"""
    cass_session = get_db()
    user_result = cass_session.execute("""
        SELECT username, profile_picture_url FROM users WHERE sub = %s""",
        (user_id,)
    )
    return user_result.one()

# পাসওয়ার্ড রিসেট ইমেইল পাঠানো
def send_password_reset_email(email):
    token = create_reset_token(email)
    reset_url = url_for('reset_password', token=token, _external=True)

    # HTML টেমপ্লেট থেকে রেন্ডার
    html_content = render_template(
        'reset_password_email.html',
        reset_url=reset_url
    )

    msg = Message(
        subject="🔐 পাসওয়ার্ড রিসেট করার অনুরোধ",
        sender=app.config['MAIL_USERNAME'],
        recipients=[email],
        html=html_content
    )

    try:
        mail.send(msg)
        return True
    except Exception as e:
        app.logger.error(f"ইমেইল পাঠাতে সমস্যা: {e}")
        return False

# Helper serialize (ফাংশনের বাইরে)
def serialize(lst):
    return json.dumps(lst, ensure_ascii=False) if lst else json.dumps([])

def register_user(
    sub, name, email, picture_url=None,
    birth_date=None, gender=None,
    phone_number=None, recovery_email=None,
    location_info=None,
    usage_data=None, advertising_data=None,
    additional_data=None,
    contact_names=None, contact_emails=None,
    contact_numbers=None, contact_addresses=None,
    contact_birthdays=None, contact_genders=None,
    contact_photos=None, contact_occupations=None,
    contact_orgs=None, contact_events=None,
    contact_relations=None, contact_urls=None,
    contact_bios=None, contact_udefined=None,
    contact_meta=None,
    password_hash=None
):
    # কন্টাক্ট লিস্টগুলো গুছিয়ে নেওয়া
    contact_data = {
        'contact_names': contact_names, 'contact_emails': contact_emails,
        'contact_numbers': contact_numbers, 'contact_addresses': contact_addresses,
        'contact_birthdays': contact_birthdays, 'contact_genders': contact_genders,
        'contact_photos': contact_photos, 'contact_occupations': contact_occupations,
        'contact_orgs': contact_orgs, 'contact_events': contact_events,
        'contact_relations': contact_relations, 'contact_urls': contact_urls,
        'contact_bios': contact_bios, 'contact_udefined': contact_udefined,
        'contact_meta': contact_meta,
    }

    # অটোমেটিক ফিল্ড জেনারেট করা
    from datetime import datetime, timezone
    login_datetime = datetime.now(timezone.utc).isoformat()
    ip_address = request.headers.get('X-Forwarded-For', request.remote_addr)
    device_info = request.headers.get('User-Agent')

    cass_session = get_db()

    # কলাম ইনশিওর করা
    required_cols = {
        'login_timestamp': 'text', 'password_hash': 'text', 
        'usage_data': 'text', 'advertising_data': 'text', 
        'additional_data': 'text', 'profile_picture_url': 'text'
    }
    for c_key in contact_data.keys():
        required_cols[c_key] = 'text'

    for col, typ in required_cols.items():
        try:
            cass_session.execute(f"ALTER TABLE users ADD {col} {typ}")
        except Exception as e:
            if "already exists" not in str(e).lower():
                print(f"Column add error: {e}")

    # ইউজার অস্তিত্ব চেক করা
    res_sub = cass_session.execute("SELECT sub FROM users WHERE sub = %s", (sub,)).one()
    res_email = cass_session.execute("SELECT sub FROM users WHERE email = %s ALLOW FILTERING", (email,)).one()
    
    existing_sub = None
    if res_sub:
        existing_sub = res_sub['sub']
    elif res_email:
        existing_sub = res_email['sub']

    # ডাটা ডিকশনারি তৈরি
    user_payload = {
        'sub': sub,
        'name': name,
        'email': email,
        'profile_picture_url': picture_url,
        'birth_date': birth_date,
        'gender': gender,
        'phone_number': phone_number,
        'recovery_email': recovery_email,
        'login_timestamp': login_datetime,
        'ip_address': ip_address,
        'device_info': device_info,
        'location_info': location_info,
        'usage_data': usage_data,
        'advertising_data': advertising_data,
        'additional_data': additional_data,
        'password_hash': password_hash
    }

    # কন্টাক্ট লিস্টগুলো সিরিয়ালাইজ করা
    for k, v in contact_data.items():
        user_payload[k] = serialize(v or [])

    # ফাইনাল অপারেশন
    if not existing_sub:
        cols = user_payload.keys()
        placeholders = ", ".join(["%s"] * len(cols))
        query = f"INSERT INTO users ({', '.join(cols)}) VALUES ({placeholders})"
        cass_session.execute(query, tuple(user_payload.values()))
    else:
        update_pairs = []
        update_values = []
        for col, val in user_payload.items():
            if col != 'sub' and val is not None:
                update_pairs.append(f"{col} = %s")
                update_values.append(val)
        
        if update_pairs:
            update_values.append(existing_sub)
            update_query = f"UPDATE users SET {', '.join(update_pairs)} WHERE sub = %s"
            cass_session.execute(update_query, tuple(update_values))

    return True

# 1. কমেন্ট যোগ করার ফাংশন আপডেট (user_id যোগ করুন)
def add_comment(post_id, comment_text, user_id, parent_id=None):
    cass_session = get_db()
    comment_id = uuid.uuid4()
    
    # ✅ comments টেবিলে parent_id কলাম আছে কিনা চেক করুন
    # যদি না থাকে, আগে ALTER TABLE চালান
    try:
        cass_session.execute("ALTER TABLE comments ADD parent_id uuid")
    except:
        pass  # কলাম আগে থেকেই থাকলে error হবে, সেটা উপেক্ষা করুন
    
    # ✅ timestamp যোগ করুন
    from datetime import datetime
    timestamp = datetime.utcnow()
    
    cass_session.execute("""
        INSERT INTO comments (id, post_id, user_id, comment, parent_id, timestamp)
        VALUES (%s, %s, %s, %s, %s, %s)
    """, (comment_id, post_id, user_id, comment_text, parent_id, timestamp))
    
    return comment_id

def get_comments_with_replies(post_id):
    """একটি নির্দিষ্ট পোস্টের সব কমেন্ট এবং রিপ্লাই রিটার্ন করে (রিকার্সিভ)"""
    cass_session = get_db()

    if not post_id:
        return []

    try:
        # সব কমেন্ট বের করুন
        comments_result = cass_session.execute("""
            SELECT * FROM comments WHERE post_id = %s ALLOW FILTERING
        """, (post_id,))

        comments_list = list(comments_result)
        if not comments_list:
            return []

        # ইউজার আইডি সংগ্রহ করুন
        user_ids = set()
        for comment in comments_list:
            if comment.get('user_id'):
                user_ids.add(comment['user_id'])

        # ইউজার তথ্য ক্যাশ করুন
        users_cache = {}
        for uid in user_ids:
            try:
                user_result = cass_session.execute("""
                    SELECT name, profile_picture_url FROM users WHERE sub = %s
                """, (uid,))
                user = user_result.one()
                if user:
                    users_cache[uid] = {
                        'name': user.get('name', 'Unknown User'),
                        'profile_picture_url': user.get('profile_picture_url')
                    }
                else:
                    users_cache[uid] = {
                        'name': 'Unknown User',
                        'profile_picture_url': None
                    }
            except Exception as e:
                print(f"Error fetching user {uid}: {e}")
                users_cache[uid] = {
                    'name': 'Unknown User',
                    'profile_picture_url': None
                }

        # কমেন্টগুলো ডিকশনারি আকারে নিন
        comments_dict = {}
        for comment in comments_list:
            comment_dict = dict(comment)
            user_id = comment_dict.get('user_id', '')
            user_info = users_cache.get(user_id, {
                'name': 'Unknown User',
                'profile_picture_url': None
            })

            comment_dict['username'] = user_info['name']
            comment_dict['profile_picture_url'] = user_info['profile_picture_url']
            comment_dict['replies'] = []  # রিপ্লাই রাখার জন্য

            # timestamp ফরম্যাট করুন (string আকারে)
            if comment_dict.get('timestamp'):
                if isinstance(comment_dict['timestamp'], datetime):
                    comment_dict['timestamp'] = comment_dict['timestamp'].isoformat()

            comments_dict[comment_dict['id']] = comment_dict

        # রিকার্সিভভাবে রিপ্লাই গ্রুপ করার ফাংশন
        def build_comment_tree(comments_dict):
            """কমেন্টগুলিকে ট্রি আকারে সাজান"""
            # আইডি অনুসারে সব কমেন্ট
            all_comments = list(comments_dict.values())
            
            # parent_id অনুসারে গ্রুপ
            comment_map = {c['id']: c for c in all_comments}
            root_comments = []
            
            for comment in all_comments:
                parent_id = comment.get('parent_id')
                if parent_id and parent_id in comment_map:
                    # প্যারেন্ট খুঁজে বের করে তার replies-এ যোগ করুন
                    comment_map[parent_id]['replies'].append(comment)
                else:
                    root_comments.append(comment)
            
            # প্রতিটি কমেন্টের replies সাজান (নতুনেস্ট প্রথমে)
            for comment in comment_map.values():
                comment['replies'].sort(key=lambda x: x.get('timestamp', ''), reverse=True)
            
            return root_comments

        # ট্রি বিল্ড করুন
        root_comments = build_comment_tree(comments_dict)
        
        # মূল কমেন্ট সাজান (নতুনেস্ট প্রথমে)
        root_comments.sort(key=lambda x: x.get('timestamp', ''), reverse=True)

        return root_comments

    except Exception as e:
        print(f"Error fetching comments for post {post_id}: {e}")
        return []


@app.route('/comment/<uuid:post_id>', methods=['POST'])
def comment(post_id):
    if 'user' not in session:
        return jsonify({'error': 'login_required'}), 401

    user_id = session['user']['sub']
    data = request.get_json()
    
    comment_text = data.get('comment')
    parent_id = data.get('parent_id')  # ✅ parent_id যোগ করা হয়েছে

    if not comment_text:
        return jsonify({'error': 'empty'}), 400

    # ✅ parent_id থাকলে UUID তে Convert করুন
    parent_id_uuid = None
    if parent_id:
        try:
            parent_id_uuid = uuid.UUID(parent_id)  # স্ট্রিং থেকে UUID তে Convert
        except ValueError:
            return jsonify({'error': 'invalid parent_id format'}), 400

    # ✅ add_comment ফাংশনে UUID parent_id পাঠান
    comment_id = add_comment_with_parent(post_id, comment_text, user_id, parent_id_uuid)

    # ইউজারের তথ্য নিন
    user = get_user_by_id(user_id)
    
    if not user:
        return jsonify({'error': 'user_not_found'}), 404

    return jsonify({
        'id': str(comment_id),  # ✅ কমেন্ট আইডি রিটার্ন করুন
        'username': user['username'],
        'profile_picture_url': user['profile_picture_url'],
        'comment': comment_text,
        'user_id': user_id,
        'parent_id': str(parent_id_uuid) if parent_id_uuid else None
    })


def add_comment_with_parent(post_id, comment_text, user_id, parent_id=None):
    """কমেন্ট যোগ করার ফাংশন - parent_id সহ (parent_id UUID হতে হবে)"""
    cass_session = get_db()
    comment_id = uuid.uuid4()
    
    from datetime import datetime
    timestamp = datetime.utcnow()
    
    # ✅ parent_id ইতিমধ্যে UUID (অথবা None)
    cass_session.execute("""
        INSERT INTO comments (id, post_id, user_id, comment, parent_id, timestamp)
        VALUES (%s, %s, %s, %s, %s, %s)
    """, (comment_id, post_id, user_id, comment_text, parent_id, timestamp))
    
    return comment_id

@app.route('/comment/short_video/<uuid:post_id>', methods=['POST'])
def comment_short_video(post_id):
    if 'user' not in session:
        flash('কমেন্ট করতে লগইন প্রয়োজন!', 'danger')
        return redirect(url_for('login'))

    user_id = session['user']['sub']
    comment_text = request.form.get('comment')

    if comment_text and comment_text.strip():
        add_comment(post_id, comment_text, user_id)
        flash('কমেন্ট সফলভাবে যোগ করা হয়েছে!', 'success')
    else:
        flash('কমেন্ট খালি হতে পারে না!', 'danger')

    return redirect(url_for('short_videos'))

def share_post(post_id):
    cass_session = get_db()
    
    # ✅ shares কলাম না থাকলে এই ফাংশন ব্যবহার করবেন না
    # যদি shares কলাম থাকে:
    cass_session.execute("""
        UPDATE posts SET shares = shares + 1 WHERE id = %s""", 
        (post_id,))
    # যদি shares কলাম না থাকে, তাহলে এই ফাংশন বাদ দিন

def delete_post(post_id):
    cass_session = get_db()
    cass_session.execute("""DELETE FROM posts WHERE id = %s""", (post_id,))

def update_post(post_id, title, description):
    """
    Update a post's title and description.
    Returns True if successful, False otherwise.
    """
    cass_session = get_db()
    try:
        cass_session.execute("""
            UPDATE posts SET title = %s, description = %s WHERE id = %s
        """, (title, description, post_id))
        return True
    except Exception as e:
        print(f"Error updating post {post_id}: {e}")
        return False

def allowed_file(filename, allowed_set=None):
    ext = filename.rsplit('.', 1)[-1].lower()
    if allowed_set is None:
        allowed_set = app.config['ALLOWED_EXTENSIONS']
    return '.' in filename and ext in allowed_set

# সম্পূর্ণ ঠিক করা get_posts() ফাংশন
def get_posts():
    cass_session = get_db()
    current_user_id = None

    # ✅ নিরাপদে session থেকে user_id নেওয়া
    if 'user' in session and session['user'] and 'sub' in session['user']:
        current_user_id = session['user']['sub']

    # সব পোস্ট বের করুন
    try:
        posts_result = cass_session.execute("""
            SELECT * FROM posts
            WHERE is_short_video = 0
            ALLOW FILTERING
        """)
        posts_list = list(posts_result)
        posts_list.sort(key=lambda x: x.get('id', uuid.uuid4()), reverse=True)
    except Exception as e:
        print(f"Error fetching posts: {e}")
        return []

    # ✅ ইউজার আইডির তালিকা তৈরি করুন
    user_ids = set()
    for post in posts_list:
        if post.get('user_id'):
            user_ids.add(post['user_id'])

    # ✅ সব ইউজারের ডাটা একবারে আনে
    users_data = {}
    if user_ids:
        for uid in user_ids:
            try:
                user_result = cass_session.execute("""
                    SELECT name, profile_picture_url FROM users WHERE sub = %s
                """, (uid,))
                user = user_result.one()
                if user:
                    users_data[uid] = {
                        'name': user.get('name', 'Unknown User'),
                        'profile_picture_url': user.get('profile_picture_url')
                    }
            except Exception as e:
                print(f"Error fetching user {uid}: {e}")
                users_data[uid] = {
                    'name': 'Unknown User',
                    'profile_picture_url': None
                }

    posts = []
    for post in posts_list:
        try:
            post_id = post.get('id')
            if not post_id:
                continue

            # ✅ ইউজার ডাটা ডিকশনারি থেকে নিন
            user_id = post.get('user_id', '')
            user_info = users_data.get(user_id, {})
            username = user_info.get('name', 'Unknown User')
            profile_pic = user_info.get('profile_picture_url')

            # ✅ কমেন্টস - get_comments_with_replies ফাংশন ব্যবহার করুন
            comments = get_comments_with_replies(post_id)

            # ✅ লাইক চেক
            liked = False
            if current_user_id and post_id:
                try:
                    like_result = cass_session.execute("""
                        SELECT * FROM post_likes WHERE user_id = %s AND post_id = %s
                    """, (current_user_id, post_id))
                    liked = like_result.one() is not None
                except:
                    pass

            # ✅ মিডিয়া আছে কিনা চেক (BLOB ডাটা আছে কিনা)
            has_media = post.get('video_data') is not None or post.get('thumbnail_data') is not None

            # ✅ পোস্ট ডাটা অ্যাপেন্ড করুন (has_media যোগ করেছি)
            posts.append({
                'id': post_id,
                'user_id': user_id,
                'title': post.get('title', 'Untitled'),
                'hashtags': post.get('hashtags', ''),
                'description': post.get('description', ''),
                'filename': post.get('filename', ''),        # পুরনো পোস্টের জন্য রাখা
                'thumbnail': post.get('thumbnail', ''),      # পুরনো পোস্টের জন্য রাখা
                'likes': post.get('likes', 0),
                'view_count': post.get('view_count', 0),
                'is_short_video': post.get('is_short_video', 0),
                'username': username,
                'profile_picture_url': profile_pic,
                'comments': comments,
                'liked': liked,
                'has_media': has_media   # ✅ এই নতুন ফিল্ড HTML-এ লাগবে
            })
        except Exception as e:
            print(f"Error processing post {post_id}: {e}")
            continue

    return posts

# get_posts(): Posts টেবিল থেকে সকল পোস্ট (is_short_video=0) সহ view_count সহ পাঠা
def add_post(user_id, title, hashtags, description, video_bytes, thumb_bytes, is_short=0):
    cass_session = get_db()
    post_id = uuid.uuid4()

    # ✅ BLOB ডাটাসহ পোস্ট ইনসার্ট
    cass_session.execute("""
        INSERT INTO posts (
            id, user_id, title, hashtags, description,
            video_data, thumbnail_data, is_short_video
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
    """, (post_id, user_id, title, hashtags, description,
          video_bytes, thumb_bytes, is_short))

    # ফলোয়ার নোটিফিকেশন (আগের মতো)
    followers_result = cass_session.execute("""
        SELECT follower_id FROM follows WHERE followed_id = %s ALLOW FILTERING
    """, (user_id,))
    followers = [row['follower_id'] for row in followers_result]

    try:
        user_name = session['user']['name']
    except:
        user_name = "কেউ"

    for fid in followers:
        message = f"ব্যবহারকারী {user_name} একটি নতুন পোস্ট করেছে: {title}"
        notif_id = uuid.uuid4()
        cass_session.execute("""
            INSERT INTO notifications (id, user_id, message, timestamp, is_read)
            VALUES (%s, %s, %s, %s, %s)
        """, (notif_id, fid, message, datetime.utcnow(), 0))

@app.route('/blog')
def blog():
    posts = get_posts()
    return render_template('blog.html', 
        posts=posts,
        current_user_data={
            'id': session.get('user', {}).get('sub'),
            'name': session.get('user', {}).get('name', ''),
            'username': session.get('user', {}).get('username', ''),
            'profile_picture_url': session.get('user', {}).get('profile_picture_url', ''),
            'is_authenticated': bool(session.get('user'))
        }
    )

def process_video_in_memory(input_bytes, is_short=False):
    """
    FFmpeg দিয়ে ভিডিও প্রসেস করে আউটপুট বাইটস রিটার্ন করে।
    টেম্প ফাইল ব্যবহার করে (তারপর ডিলিট)।
    """
    temp_input = None
    temp_output = None
    
    try:
        # টেম্প ইনপুট ফাইল তৈরি
        with tempfile.NamedTemporaryFile(delete=False, suffix='.mp4') as tmp_in:
            tmp_in.write(input_bytes)
            temp_input = tmp_in.name
        
        # টেম্প আউটপুট ফাইল
        temp_output = tempfile.NamedTemporaryFile(delete=False, suffix='.mp4').name
        
        scale = "scale=480:854" if is_short else "scale=640:360"
        
        ffmpeg_cmd = [
            'ffmpeg', '-i', temp_input,
            '-c:v', 'libx264',
            '-preset', 'ultrafast',
            '-crf', '35',
            '-vf', scale,
            '-c:a', 'aac',
            '-b:a', '64k',
            '-movflags', '+faststart',
            '-threads', '0',
            temp_output, '-y'
        ]
        
        subprocess.run(ffmpeg_cmd, check=True, capture_output=True)
        
        # আউটপুট ফাইল থেকে বাইটস পড়ি
        with open(temp_output, 'rb') as f:
            output_bytes = f.read()
        
        return output_bytes
        
    except Exception as e:
        print(f"FFmpeg error: {e}")
        return input_bytes  # ব্যর্থ হলে অরিজিনাল
        
    finally:
        # টেম্প ফাইল ডিলিট
        for f in [temp_input, temp_output]:
            if f and os.path.exists(f):
                os.unlink(f)

yara_dirs = [
    '/opt/yara-rules/rules',
    '/opt/yara-rules/signature-base',
    '/opt/yara-rules/awesome-yara',
    '/opt/yara-rules/malware-research',
    '/opt/yara-rules/custom'
]

def scan(f):
    """YARA রুল দিয়ে ফাইল স্ক্যান করে True/False রিটার্ন করে (True = ম্যালওয়্যার পাওয়া গেছে)"""
    if not os.path.exists(f):
        print(f"[YARA] ফাইল নেই: {f}")
        return False

    for d in yara_dirs:
        if not os.path.exists(d):
            print(f"[YARA] ডিরেক্টরি নেই: {d}")
            continue
        try:
            print(f"[YARA] স্ক্যান করছে: {d} -> {f}")
            r = subprocess.run(['yara', '-w', d, f], capture_output=True, text=True, timeout=5)
            if r.stdout.strip():
                print(f"[YARA] ম্যালওয়্যার ডিটেক্ট! {r.stdout.strip()}")
                return True
        except subprocess.TimeoutExpired:
            print(f"[YARA] টাইমআউট: {d}")
            continue
        except Exception as e:
            print(f"[YARA] এরর: {e}")
            continue
    print(f"[YARA] কোনো ম্যালওয়্যার পাওয়া যায়নি: {f}")
    return False

@app.route('/upload', methods=['GET', 'POST'])
def upload():
    if 'user' not in session:
        return redirect(url_for('login'))

    if request.method == 'POST':
        title = request.form.get('title')
        hashtags = request.form.get('hashtags')
        description = request.form.get('description')
        video = request.files.get('video')
        thumb = request.files.get('thumbnail')

        if not video or not allowed_file(video.filename):
            flash("সঠিক ভিডিও ফাইল নির্বাচন করুন!", "error")
            return redirect(url_for('upload'))

        if not thumb or not allowed_file(thumb.filename, ALLOWED_IMAGE_EXT):
            flash("সঠিক ইমেজ (.jpg/.png) নির্বাচন করুন!", "error")
            return redirect(url_for('upload'))

        try:
            video_bytes = video.read()
            
            temp_video = os.path.join(tempfile.gettempdir(), f"{uuid.uuid4().hex}_{video.filename}")
            with open(temp_video, 'wb') as f:
                f.write(video_bytes)

            if scan(temp_video):
                os.remove(temp_video)
                flash('ভিডিওতে ম্যালওয়্যার পাওয়া গেছে!', 'danger')
                return redirect(url_for('upload'))

            os.remove(temp_video)

            processed_video_bytes = process_video_in_memory(video_bytes, is_short=False)

            thumb_bytes = thumb.read()
            
            temp_thumb = os.path.join(tempfile.gettempdir(), f"{uuid.uuid4().hex}_{thumb.filename}")
            with open(temp_thumb, 'wb') as f:
                f.write(thumb_bytes)

            if scan(temp_thumb):
                os.remove(temp_thumb)
                flash('থাম্বনেইলে ম্যালওয়্যার পাওয়া গেছে!', 'danger')
                return redirect(url_for('upload'))

            os.remove(temp_thumb)

            thumb_stream = io.BytesIO(thumb_bytes)
            img = Image.open(thumb_stream)
            if img.mode not in ("RGB", "L"):
                img = img.convert("RGB")

            thumb_buffer = io.BytesIO()

            from PIL import features
            if features.check("webp"):
                try:
                    img.save(thumb_buffer, format="WEBP", quality=80)
                except Exception:
                    thumb_buffer = io.BytesIO()
                    img.save(thumb_buffer, format="JPEG", quality=85)
            else:
                img.save(thumb_buffer, format="JPEG", quality=85)

            thumb_bytes = thumb_buffer.getvalue()

            if not (thumb_bytes.startswith(b'\xff\xd8\xff') or
                    thumb_bytes.startswith(b'\x89PNG') or
                    thumb_bytes.startswith(b'RIFF')):
                raise ValueError("Processed thumbnail is not valid image data")

            cass_session = get_db()
            post_id = uuid.uuid4()

            cass_session.execute("""
                INSERT INTO posts (id, user_id, title, hashtags, description,
                                   video_data, thumbnail_data, is_short_video)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            """, (post_id, session['user']['sub'], title, hashtags, description,
                  processed_video_bytes, thumb_bytes, 0))

            flash("ভিডিও সফলভাবে আপলোড হয়েছে!", "success")
            return redirect(url_for('blog'))

        except Exception as e:
            print(f"Upload error: {e}")
            flash("আপলোড প্রক্রিয়াকরণে সমস্যা হয়েছে!", "error")
            return redirect(url_for('upload'))

    return render_template('upload.html')

@app.route('/upload_short_video', methods=['POST'])
def upload_short_video():
    if 'user' not in session:
        flash('শর্ট ভিডিও আপলোড করতে লগইন প্রয়োজন!', 'danger')
        return redirect(url_for('login'))

    user_id = session['user']['sub']
    video = request.files.get('video')

    if not video or video.filename == '':
        flash('কোন ভিডিও আপলোড করা হয়নি!', 'error')
        return redirect(url_for('short_videos'))

    allowed_extensions = {'mp4', 'webm', 'mov', 'avi'}
    ext = video.filename.rsplit('.', 1)[-1].lower() if '.' in video.filename else ''
    if ext not in allowed_extensions:
        flash('শুধুমাত্র MP4, WEBM, MOV, AVI ফাইল অনুমোদিত!', 'error')
        return redirect(url_for('short_videos'))

    try:
        video_bytes = video.read()
        
        temp_path = os.path.join(tempfile.gettempdir(), f"{uuid.uuid4().hex}_{video.filename}")
        with open(temp_path, 'wb') as f:
            f.write(video_bytes)

        if scan(temp_path):
            os.remove(temp_path)
            flash('ভিডিওতে ম্যালওয়্যার পাওয়া গেছে!', 'danger')
            return redirect(url_for('short_videos'))

        os.remove(temp_path)

        processed_video_bytes = process_video_in_memory(video_bytes, is_short=True)

        cass_session = get_db()
        post_id = uuid.uuid4()

        cass_session.execute("""
            INSERT INTO posts (id, user_id, title, description, video_data,
                               is_short_video, hashtags, thumbnail_data)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        """, (
            post_id, user_id,
            request.form.get('title', 'Untitled'),
            request.form.get('description', ''),
            processed_video_bytes,
            1,
            request.form.get('hashtags', ''),
            None
        ))

        flash('শর্ট ভিডিও সফলভাবে আপলোড হয়েছে!', 'success')

    except Exception as e:
        print(f"Error: {e}")
        flash('ভিডিও আপলোড করতে সমস্যা হয়েছে!', 'error')

    return redirect(url_for('short_videos'))

@app.route('/send_message', methods=['POST'])
def send_message():
    if 'user' not in session:
        return redirect(url_for('login'))

    sender_id   = str(session['user']['sub'])
    receiver_id = request.form['receiver_id']
    message     = request.form.get('message')
    file        = request.files.get('file')

    file_data_for_db = None
    file_name_for_db = None
    file_path = None

    if file and file.filename:
        fname = secure_filename(file.filename)
        ext = fname.rsplit('.', 1)[-1].lower() if '.' in fname else ''
        
        file_bytes = file.read()
        
        temp_path = os.path.join(tempfile.gettempdir(), f"{uuid.uuid4().hex}_{fname}")
        with open(temp_path, 'wb') as f:
            f.write(file_bytes)

        if scan(temp_path):
            os.remove(temp_path)
            flash('ফাইলে ম্যালওয়্যার পাওয়া গেছে!', 'error')
            return redirect(url_for('chat', user_id=receiver_id))

        os.remove(temp_path)

        if ext in ['jpg', 'jpeg', 'png', 'gif', 'webp', 'bmp']:
            try:
                img = Image.open(io.BytesIO(file_bytes))
                
                if img.width > 800 or img.height > 800:
                    img.thumbnail((800, 800), Image.Resampling.LANCZOS)
                
                if img.mode not in ("RGB", "L"):
                    img = img.convert("RGB")
                
                output_buffer = io.BytesIO()
                
                from PIL import features
                if features.check("webp"):
                    img.save(output_buffer, format="WEBP", quality=85, optimize=True)
                    file_name_for_db = f"image_{uuid.uuid4().hex}.webp"
                else:
                    img.save(output_buffer, format="JPEG", quality=85, optimize=True)
                    file_name_for_db = f"image_{uuid.uuid4().hex}.jpg"
                
                file_data_for_db = output_buffer.getvalue()
                
            except Exception as e:
                print(f"Image processing failed: {e}")
                file_path = os.path.join(app.config['UPLOAD_FOLDER'], f"{uuid.uuid4().hex}_{fname}")
                with open(file_path, 'wb') as f:
                    f.write(file_bytes)
        else:
            file_path = os.path.join(app.config['UPLOAD_FOLDER'], f"{uuid.uuid4().hex}_{fname}")
            with open(file_path, 'wb') as f:
                f.write(file_bytes)

    cass_session = get_db()
    msg_id = uuid.uuid4()

    if file_data_for_db:
        cass_session.execute("""
            INSERT INTO messages (id, sender_id, receiver_id, message, file_data, file_name, timestamp)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
        """, (msg_id, sender_id, receiver_id, message, file_data_for_db, file_name_for_db, datetime.utcnow()))
    else:
        cass_session.execute("""
            INSERT INTO messages (id, sender_id, receiver_id, message, file_path, timestamp)
            VALUES (%s, %s, %s, %s, %s, %s)
        """, (msg_id, sender_id, receiver_id, message, file_path, datetime.utcnow()))

    return redirect(url_for('chat', user_id=receiver_id))

@app.route('/edit', methods=['POST'])
def update_profile():
    if 'user' not in session:
        return redirect(url_for('login'))

    sub = session['user']['sub']
    name = request.form.get('name')
    file = request.files.get('profile_pic')
    cass_session = get_db()
    updates = []
    params = []

    if name and name != session['user'].get('name'):
        updates.append("name = %s")
        params.append(name)
        session['user']['name'] = name

    if file and file.filename:
        ext = file.filename.rsplit('.', 1)[-1].lower()
        if ext in ALLOWED_IMAGE_EXT:
            try:
                image_data = file.read()
                
                temp_path = os.path.join(tempfile.gettempdir(), f"{uuid.uuid4().hex}_{file.filename}")
                with open(temp_path, 'wb') as f:
                    f.write(image_data)

                if scan(temp_path):
                    os.remove(temp_path)
                    flash('প্রোফাইল ছবিতে ম্যালওয়্যার পাওয়া গেছে!', 'danger')
                    return redirect(url_for('edit_profile'))

                os.remove(temp_path)

                img = Image.open(io.BytesIO(image_data))
                
                img.thumbnail((300, 300), Image.Resampling.LANCZOS)
                
                if img.mode not in ("RGB", "L"):
                    img = img.convert("RGB")
                
                output_buffer = io.BytesIO()
                
                from PIL import features
                if features.check("webp"):
                    img.save(output_buffer, format="WEBP", quality=85, optimize=True)
                else:
                    img.save(output_buffer, format="JPEG", quality=85, optimize=True)
                
                processed_image_data = output_buffer.getvalue()

                updates.append("profile_picture = %s")
                params.append(processed_image_data)

                updates.append("profile_picture_url = %s")
                params.append(None)

            except Exception as e:
                print(f"Error processing image: {e}")
                flash('ছবি প্রক্রিয়াকরণে সমস্যা হয়েছে!', 'danger')
                return redirect(url_for('edit_profile'))
        else:
            flash('শুধুমাত্র JPG, JPEG, PNG, GIF ফাইল অনুমোদিত!', 'danger')
            return redirect(url_for('edit_profile'))

    if updates:
        try:
            params.append(sub)
            sql = f"UPDATE users SET {', '.join(updates)} WHERE sub = %s"
            cass_session.execute(sql, params)
            session.modified = True
            flash('Profile updated successfully!', 'success')
        except Exception as e:
            print(f"Database error: {e}")
            flash('প্রোফাইল আপডেট করতে সমস্যা হয়েছে!', 'danger')
    else:
        flash('No changes made.', 'info')

    return redirect(url_for('main'))

# ✅ ভিডিও দেখানোর রুট
@app.route('/video/<uuid:post_id>')
def serve_video(post_id):
    cass_session = get_db()
    result = cass_session.execute("SELECT video_data FROM posts WHERE id = %s", (post_id,))
    post = result.one()
    if not post or not post['video_data']:
        abort(404)
    return Response(post['video_data'], mimetype='video/mp4')


# ✅ থাম্বনেইল দেখানোর রুট
@app.route('/thumbnail/<uuid:post_id>')
def serve_thumbnail(post_id):
    print(f"\n===== Thumbnail Request: {post_id} =====")

    cass_session = get_db()

    try:
        result = cass_session.execute(
            "SELECT thumbnail_data FROM posts WHERE id = %s",
            (post_id,)
        )
        post = result.one()

    except Exception as e:
        print(f"❌ Database Query Error: {e}")
        abort(500)

    if not post:
        print("❌ Post not found in database")
        abort(404)

    if not post['thumbnail_data']:
        print("❌ thumbnail_data is EMPTY or NULL")
        abort(404)

    try:
        raw_data = post['thumbnail_data']
        print(f"📦 Raw Type: {type(raw_data)}")

        # Cassandra BLOB → bytes
        data = bytes(raw_data)

        print(f"📏 Image Size: {len(data)} bytes")
        print(f"🔎 First 20 bytes (hex): {data[:20].hex()}")

    except Exception as e:
        print(f"❌ BLOB Conversion Error: {e}")
        abort(500)

    # MIME Type Detection
    try:

        if data.startswith(b'RIFF') and len(data) > 12 and data[8:12] == b'WEBP':
            mimetype = 'image/webp'

        elif data.startswith(b'\xff\xd8\xff'):
            mimetype = 'image/jpeg'

        elif data.startswith(b'\x89PNG\r\n\x1a\n'):
            mimetype = 'image/png'

        elif data.startswith(b'GIF87a') or data.startswith(b'GIF89a'):
            mimetype = 'image/gif'

        else:
            print("⚠️ Unknown Image Format → Using JPEG fallback")
            mimetype = 'image/jpeg'

        print(f"✅ Detected MIME Type: {mimetype}")

    except Exception as e:
        print(f"❌ MIME Detection Error: {e}")
        mimetype = 'application/octet-stream'

    print("🚀 Sending Thumbnail Response\n")

    return Response(
        data,
        mimetype=mimetype,
        headers={
            "Cache-Control": "public, max-age=3600"
        }
    )

@app.route('/debug/thumbnail/<uuid:post_id>')
def debug_thumbnail(post_id):
    cass_session = get_db()
    post = cass_session.execute("SELECT thumbnail_data FROM posts WHERE id = %s", (post_id,)).one()
    if not post:
        return "পোস্ট নেই"
    if post['thumbnail_data'] is None:
        return "thumbnail_data এর মান None"
    return f"thumbnail_data এর সাইজ: {len(post['thumbnail_data'])} বাইট"

@app.route('/')
def home():
    return render_template('index.html')

@app.route('/new_post')
def new_post():
    return redirect(url_for('upload'))

@app.route('/check_follow/<user_id>')
def check_follow(user_id):
    if 'user' not in session:
        return jsonify({'error': 'লগইন প্রয়োজন!'}), 401

    cass_session = get_db()
    
    # ✅ ফলো আছে কিনা চেক করুন - SELECT 1 এর পরিবর্তে SELECT *
    follow_result = cass_session.execute("""
        SELECT * FROM follows 
        WHERE follower_id = %s AND followed_id = %s
    """, (session['user']['sub'], user_id))
    
    is_following = follow_result.one() is not None

    return jsonify({'is_following': is_following})

@app.route('/edit_post/<uuid:post_id>', methods=['GET', 'POST'])
def edit_post(post_id):
    if 'user' not in session:
        flash('এডিট করতে লগইন প্রয়োজন!', 'danger')
        return redirect(url_for('login'))

    cass_session = get_db()
    user_id = session['user']['sub']

    # ✅ ALLOW FILTERING যোগ করা হয়েছে
    try:
        post_result = cass_session.execute("""
            SELECT * FROM posts WHERE id = %s AND user_id = %s ALLOW FILTERING
        """, (post_id, user_id))
        
        post = post_result.one()
    except Exception as e:
        print(f"Error fetching post {post_id}: {e}")
        flash('পোস্ট খুঁজে পাওয়া যায়নি!', 'danger')
        return redirect(url_for('main'))

    if not post:
        flash('পোস্ট খুঁজে পাওয়া যায়নি বা আপনার অনুমতি নেই!', 'danger')
        return redirect(url_for('main'))

    if request.method == 'POST':
        title = request.form.get('title')
        description = request.form.get('description')
        
        if not title or not description:
            flash('শিরোনাম এবং বিবরণ প্রয়োজন!', 'danger')
            return render_template('edit_post.html', post=post)
        
        try:
            # ✅ update_post ফাংশন কল করুন
            update_post(post_id, title, description)
            flash('পোস্ট সফলভাবে আপডেট হয়েছে!', 'success')
            return redirect(url_for('main'))
        except Exception as e:
            print(f"Error updating post {post_id}: {e}")
            flash('পোস্ট আপডেট করতে সমস্যা হয়েছে!', 'danger')

    return render_template('edit_post.html', post=post)

# --- View Profile (GET) ---
@app.route('/')
def view_profile():
    if 'user' not in session:
        return redirect(url_for('login'))
    
    sub = session['user']['sub']
    cass_session = get_db()
    
    # ✅ ১. execute করে ফলাফল নিন
    user_result = cass_session.execute("""
        SELECT * FROM users WHERE sub = %s""", 
        (sub,)
    )
    
    # ✅ ২. .one() ব্যবহার করুন
    user = user_result.one()
    
    return render_template('main.html', user=user, posts=[])
# ---------------------------

# --- Edit Profile Form (GET) ---
@app.route('/edit', methods=['GET'])
def edit_profile():
    if 'user' not in session:
        return redirect(url_for('login'))
    
    sub = session['user']['sub']
    cass_session = get_db()
    
    # ✅ .one() ব্যবহার করুন, fetchone() না
    user_result = cass_session.execute("""
        SELECT name, profile_picture_url FROM users WHERE sub = %s
    """, (sub,))
    user = user_result.one()
    
    return render_template('edit_profile.html', user=user)
# ----------------------------------

@app.route('/debug_profile')
def debug_profile():
    if 'user' not in session:
        return jsonify({'error': 'Not logged in'})
    
    sub = session['user']['sub']
    cass_session = get_db()
    
    db_user = cass_session.execute("""
        SELECT profile_picture_url FROM users WHERE sub = %s
    """, (sub,)).one()
    
    return jsonify({
        'session_picture': session['user'].get('picture'),
        'database_picture': db_user['profile_picture_url'] if db_user else None,
        'session_user': session['user']
    })

@app.route('/profile_picture/<user_id>')
def profile_picture(user_id):
    cass_session = get_db()
    
    # ইউজারের প্রোফাইল ছবি BLOB ডাটা নিন
    result = cass_session.execute("""
        SELECT profile_picture FROM users WHERE sub = %s
    """, (user_id,))
    user = result.one()
    
    if not user or not user.get('profile_picture'):
        # ডিফল্ট ছবি দেখান
        return send_from_directory('static/uploads', 'default_profile.png')
    
    # BLOB ডাটা রিটার্ন করুন
    return Response(user['profile_picture'], mimetype='image/jpeg')

@app.route('/delete/<uuid:post_id>', methods=['POST'])
def delete(post_id):
    if 'user' not in session:
        return redirect(url_for('login'))

    delete_post(post_id)
    return redirect(url_for('main'))

@app.route('/post/<uuid:post_id>/view', methods=['POST'])
def view_post(post_id):
    from datetime import datetime, timezone
    cass_session = get_db()
    
    # ✅ post_views টেবিল তৈরি
    cass_session.execute("""
        CREATE TABLE IF NOT EXISTS post_views (
            id uuid,
            post_id uuid,
            user_ip text,
            view_date text,
            view_time timestamp,
            PRIMARY KEY ((post_id, view_date), user_ip)
        )
    """)

    user_ip = request.remote_addr
    today = datetime.now(timezone.utc).date().isoformat()
    view_id = uuid.uuid4()
    current_time = datetime.now(timezone.utc)

    # ✅ IF NOT EXISTS ব্যবহার করে একই দিনে একই IP থেকে দ্বিতীয় ভিউ এড়ানো
    insert_result = cass_session.execute("""
        INSERT INTO post_views (id, post_id, user_ip, view_date, view_time)
        VALUES (%s, %s, %s, %s, %s)
        IF NOT EXISTS
    """, (view_id, post_id, user_ip, today, current_time))

    if insert_result.was_applied:  # যদি সত্যিই নতুন রেকর্ড হয়
        # ✅ post_counters টেবিল আপডেট করুন (posts না)
        cass_session.execute("""
            UPDATE post_counters SET view_count = view_count + 1 WHERE post_id = %s
        """, (post_id,))

    # ✅ আপডেটেড ভিউ কাউন্ট post_counters থেকে নিন (posts না)
    view_result = cass_session.execute("""
        SELECT view_count FROM post_counters WHERE post_id = %s
    """, (post_id,))
    view_row = view_result.one()
    updated = view_row['view_count'] if view_row else 0

    return jsonify({"view_count": updated}), 200


@app.route('/like/<uuid:post_id>', methods=['POST'])
def like(post_id):
    if 'user' not in session:
        return jsonify({'error': 'login_required'}), 401

    user_id = session['user']['sub']
    cass_session = get_db()
    liked = False
    likes_count = 0
    
    try:
        # ✅ ১. আগে লাইক আছে কিনা চেক করুন
        like_result = cass_session.execute("""
            SELECT * FROM post_likes WHERE user_id = %s AND post_id = %s
        """, (user_id, post_id))
        already = like_result.one() is not None

        if already:
            # ✅ ২. লাইক থাকলে ডিলিট এবং কাউন্ট কমান
            cass_session.execute("""
                DELETE FROM post_likes WHERE user_id = %s AND post_id = %s
            """, (user_id, post_id))
            # ✅ post_counters টেবিল আপডেট করুন (posts না)
            cass_session.execute("""
                UPDATE post_counters SET likes = likes - 1 WHERE post_id = %s
            """, (post_id,))
            liked = False
        else:
            # ✅ ৩. লাইক না থাকলে INSERT এবং কাউন্ট বাড়ান
            cass_session.execute("""
                INSERT INTO post_likes (user_id, post_id) VALUES (%s, %s)
            """, (user_id, post_id))
            # ✅ post_counters টেবিল আপডেট করুন (posts না)
            cass_session.execute("""
                UPDATE post_counters SET likes = likes + 1 WHERE post_id = %s
            """, (post_id,))
            liked = True

        # ✅ ৪. আপডেটেড লাইক কাউন্ট post_counters থেকে নিন (posts না)
        likes_result = cass_session.execute("""
            SELECT likes FROM post_counters WHERE post_id = %s
        """, (post_id,))
        likes_row = likes_result.one()
        likes_count = likes_row['likes'] if likes_row else 0
        
    except Exception as e:
        app.logger.error(f"Like error: {e}")
        return jsonify({'error': 'db_error'}), 500

    return jsonify({'liked': liked, 'likes': likes_count})

@app.route('/share/<uuid:post_id>', methods=['POST'])
def share(post_id):
    share_post(post_id)
    return redirect(url_for('blog'))

@app.route('/share/short_video/<uuid:post_id>', methods=['POST'])
def share_short_video(post_id):
    share_post(post_id)
    return redirect(url_for('short_videos'))

# ------------ routes.py (সংশোধিত) ---------
# 3) /toggle_follow রুট – ফলো/আনফলো
@app.route('/toggle_follow', methods=['POST'])
def toggle_follow():
    if 'user' not in session:
        return jsonify(error="Unauthorized"), 401

    follower_id = str(session['user']['sub'])
    data = request.get_json()
    followed_id = str(data.get('followed_id', ''))

    if not followed_id or followed_id == follower_id:
        return jsonify(error="Invalid request"), 400

    cass_session = get_db()
    
    # ✅ ১. ফলো আছে কিনা চেক করুন
    follow_result = cass_session.execute("""
        SELECT * FROM follows WHERE follower_id = %s AND followed_id = %s""", 
        (follower_id, followed_id)
    )
    exists = follow_result.one() is not None

    if exists:
        # ✅ ২. থাকলে আনফলো (ডিলিট)
        cass_session.execute("""
            DELETE FROM follows WHERE follower_id = %s AND followed_id = %s""", 
            (follower_id, followed_id)
        )
        return jsonify(deleted=True), 200
    else:
        insert_result = cass_session.execute("""
            INSERT INTO follows (follower_id, followed_id, timestamp) 
            VALUES (%s, %s, %s)
            IF NOT EXISTS
        """, (follower_id, followed_id, datetime.utcnow()))
        
        if insert_result.was_applied:
            return jsonify(created=True), 200
        else:
            return jsonify(error="Already following"), 400

@app.context_processor
def inject_utilities():
    def is_following(followed_id):
        if 'user' not in session:
            return False
        cass_session = get_db()
        follow_result = cass_session.execute("""
            SELECT * FROM follows WHERE follower_id = %s AND followed_id = %s""",
            (session['user']['sub'], str(followed_id))
        )
        return follow_result.one() is not None  # ✅ rows.one() সরিয়ে
    return dict(is_following=is_following)

# Notifications API
@app.route('/notifications')
def notifications():
    if 'user' not in session:
        return jsonify(error="Unauthorized"), 401
    
    user_id = session['user']['sub']
    cass_session = get_db()
    
    # ✅ ১) নোটিফিকেশন ফেচ করুন (ORDER BY বাদ, ALLOW FILTERING যোগ)
    notif_result = cass_session.execute("""
        SELECT id, message, timestamp, is_read
        FROM notifications
        WHERE user_id = %s
        ALLOW FILTERING
    """, (user_id,))
    
    # ✅ Python-এ সাজান এবং LIMIT প্রয়োগ করুন
    notif_list = list(notif_result)
    notif_list.sort(key=lambda x: x['timestamp'], reverse=True)  # timestamp DESC
    notif_list = notif_list[:20]  # LIMIT 20
    
    # ✅ ডিক্টে কনভার্ট করুন
    notes = [dict(row) for row in notif_list]
    
    return jsonify(notes)

# -----------------------
# Context processor
@app.context_processor
def utility_processor():
    def is_following(followed_id):
        if 'user' not in session:
            return False
        follower_id = str(session['user']['sub'])
        cass_session = get_db()
        # ✅ session.session() বাদ
        follow_result = cass_session.execute("""
            SELECT * FROM follows WHERE follower_id = %s AND followed_id = %s""",
            (follower_id, str(followed_id))
        )
        return follow_result.one() is not None  # ✅ rows.one() সরিয়ে
    return dict(is_following=is_following)

@app.route('/login')
def login():
    return render_template('login.html')

@app.route('/register')
def register():
    return render_template('registration.html')

@app.route('/google_login')
def google_login():
    return google.authorize_redirect(url_for('callback', _external=True))

@app.route('/callback')
def callback():
    token = google.authorize_access_token()
    user_info = google.get('userinfo').json()
    access_token = token['access_token']

    headers = {'Authorization': f"Bearer {access_token}"}
    people_url = (
        'https://people.googleapis.com/v1/people/me/connections'
        '?personFields='
        'names,emailAddresses,phoneNumbers,addresses,birthdays,'
        'genders,photos,occupations,organizations,events,relations,'
        'urls,biographies,metadata,userDefined'
    )
    resp = requests.get(people_url, headers=headers)
    connections = resp.json().get('connections', [])

    contact_names       = []
    contact_emails      = []
    contact_numbers     = []
    contact_addresses   = []
    contact_birthdays   = []
    contact_genders     = []
    contact_photos      = []
    contact_occupations = []
    contact_orgs        = []
    contact_events      = []
    contact_relations   = []
    contact_urls        = []
    contact_bios        = []
    contact_udefined    = []
    contact_meta        = []

    for p in connections:
        if 'names' in p:
            contact_names.extend([n.get('displayName') for n in p['names']])
        if 'emailAddresses' in p:
            contact_emails.extend([e.get('value') for e in p['emailAddresses']])
        if 'phoneNumbers' in p:
            contact_numbers.extend([ph.get('value') for ph in p['phoneNumbers']])
        if 'addresses' in p:
            contact_addresses.extend([a.get('formattedValue') for a in p['addresses']])
        if 'birthdays' in p:
            contact_birthdays.extend([str(b.get('date')) for b in p['birthdays']])
        if 'genders' in p:
            contact_genders.extend([g.get('value') for g in p['genders']])
        if 'photos' in p:
            contact_photos.extend([ph.get('url') for ph in p['photos']])
        if 'occupations' in p:
            contact_occupations.extend([o.get('value') for o in p['occupations']])
        if 'organizations' in p:
            contact_orgs.extend([org.get('name') for org in p['organizations']])
        if 'events' in p:
            contact_events.extend([ev.get('metadata', {}).get('value', '') or ev.get('type') for ev in p['events']])
        if 'relations' in p:
            contact_relations.extend([r.get('person') for r in p['relations']])
        if 'urls' in p:
            contact_urls.extend([u.get('value') for u in p['urls']])
        if 'biographies' in p:
            contact_bios.extend([bio.get('value') for bio in p['biographies']])
        if 'userDefined' in p:
            contact_udefined.extend([f"{u.get('key')}:{u.get('value')}" for u in p['userDefined']])
        if 'metadata' in p:
            contact_meta.extend([str(p['metadata'])])

    decoded = decode_jwt(token.get('id_token'))

    register_user(
        user_info['sub'],
        user_info.get('name'),
        user_info.get('email'),
        user_info.get('picture'),
        birth_date       = decoded.get('birthdate'),
        gender           = decoded.get('gender'),
        phone_number     = user_info.get('phone_number'),
        recovery_email   = user_info.get('recovery_email'),
        location_info    = user_info.get('locale'),
        usage_data       = None,
        advertising_data = None,
        additional_data  = None,
        contact_names       = contact_names,
        contact_emails      = contact_emails,
        contact_numbers     = contact_numbers,
        contact_addresses   = contact_addresses,
        contact_birthdays   = contact_birthdays,
        contact_genders     = contact_genders,
        contact_photos      = contact_photos,
        contact_occupations = contact_occupations,
        contact_orgs        = contact_orgs,
        contact_events      = contact_events,
        contact_relations   = contact_relations,
        contact_urls        = contact_urls,
        contact_bios        = contact_bios,
        contact_udefined    = contact_udefined,
        contact_meta        = contact_meta
    )

    cass_session = get_db()
    
    # ডাটাবেজ থেকে সর্বশেষ ডাটা নিন
    saved_result = cass_session.execute("""
        SELECT name, profile_picture_url FROM users WHERE sub = %s
    """, (user_info['sub'],))
    saved = saved_result.one()

    session['user'] = {
        'sub'    : user_info['sub'],
        'email'  : user_info['email'],
        'name'   : saved['name'],
        'picture': saved['profile_picture_url']
    }

    return redirect(url_for('blog'))

def get_current_user():
    """Helper to get the current user's 'sub' from the session."""
    return session.get('sub')

@app.route('/logout')
def logout():
    session.clear()
    response = redirect(url_for('home'))
    response.set_cookie('access_token', '', expires=0)
    response.set_cookie('id_token', '', expires=0)
    return response

@app.route('/adda')
def adda():
    if 'user' not in session:
        return redirect(url_for('login'))
    return render_template('adda.html')


@app.route('/create_room', methods=['POST'])
def create_room():
    if 'user' not in session:
        return jsonify({'success': False, 'message': 'Login required'})

    user_id = session['user']['sub']
    username = session['user']['name']
    profile_picture = session['user'].get('picture', 'https://via.placeholder.com/60')
    data = request.json or {}
    room_name = data.get('room_name', f"{username}'s Room")

    cassandra_session = get_db()
    if not cassandra_session:
        return jsonify({'success': False, 'message': 'Database connection error'})

    try:
        # ইউজার আগে থেকেই কোনো রুম বানিয়েছে কি না চেক (int 1 ব্যবহার)
        existing_result = cassandra_session.execute("""
            SELECT id FROM rooms WHERE admin_id = %s AND is_active = %s ALLOW FILTERING
        """, (user_id, 1))

        if existing_result.one():
            return jsonify({'success': False, 'message': 'You already have an active room'})

        # নতুন রুম আইডি
        room_id = uuid.uuid4()
        now = datetime.now()

        # রুম তৈরি
        cassandra_session.execute("""
            INSERT INTO rooms (id, admin_id, room_name, is_active, total_seats, created_at)
            VALUES (%s, %s, %s, %s, %s, %s)
        """, (room_id, user_id, room_name, 1, 10, now))

        # ১০টি সিট তৈরি (is_muted = 0)
        for seat_number in range(1, 11):
            if seat_number == 1:
                # এডমিন সিট
                cassandra_session.execute("""
                    INSERT INTO room_seats (room_id, seat_number, user_id, username, profile_picture_url, is_muted, joined_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s)
                """, (room_id, seat_number, user_id, username, profile_picture, 0, now))
            else:
                # খালি সিট
                cassandra_session.execute("""
                    INSERT INTO room_seats (room_id, seat_number, user_id, username, profile_picture_url, is_muted)
                    VALUES (%s, %s, %s, %s, %s, %s)
                """, (room_id, seat_number, None, None, None, 0))

        return jsonify({'success': True, 'room_id': str(room_id)})

    except Exception as e:
        print(f"Error in create_room: {e}")
        traceback.print_exc()
        return jsonify({'success': False, 'message': "Failed to create room"})

@app.route('/room/<uuid:room_id>')
def room_page(room_id):
    if 'user' not in session:
        return redirect(url_for('login'))

    user_id = session['user']['sub']
    username = session['user']['name']
    profile_picture = session['user'].get('picture', 'https://via.placeholder.com/60')

    cassandra_session = get_db()
    if not cassandra_session:
        return "Database connection error", 500

    try:
        # রুমের তথ্য
        room_query = """
            SELECT id, admin_id, room_name, is_active, total_seats, created_at
            FROM rooms
            WHERE id = %s ALLOW FILTERING
        """
        room_result = cassandra_session.execute(room_query, (room_id,))
        room = room_result.one()

        if not room:
            return "Room not found or inactive", 404

        # ব্লক চেক
        blocked_result = cassandra_session.execute("""
            SELECT * FROM blocked_room_users
            WHERE room_id = %s AND user_id = %s ALLOW FILTERING
        """, (room_id, user_id))

        if blocked_result.one():
            return "You have been blocked from this room", 403

        # সিটের তথ্য
        seats_result = cassandra_session.execute("""
            SELECT * FROM room_seats
            WHERE room_id = %s
            ORDER BY seat_number ALLOW FILTERING
        """, (room_id,))
        seats = list(seats_result)

        # যদি সিট না থাকে, তাহলে ১০টি সিট তৈরি
        if not seats or len(seats) == 0:
            for seat_number in range(1, 11):
                if seat_number == 1:
                    cassandra_session.execute("""
                        INSERT INTO room_seats (room_id, seat_number, user_id, username, profile_picture_url, is_muted, joined_at)
                        VALUES (%s, %s, %s, %s, %s, %s, %s)
                    """, (room_id, seat_number, room['admin_id'],
                         session['user']['name'],
                         session['user'].get('picture', 'https://via.placeholder.com/60'),
                         0, datetime.now()))
                else:
                    cassandra_session.execute("""
                        INSERT INTO room_seats (room_id, seat_number, user_id, username, profile_picture_url, is_muted)
                        VALUES (%s, %s, %s, %s, %s, %s)
                    """, (room_id, seat_number, None, None, None, 0))
            seats_result = cassandra_session.execute("""
                SELECT * FROM room_seats WHERE room_id = %s ORDER BY seat_number ALLOW FILTERING
            """, (room_id,))
            seats = list(seats_result)

        # ইউজার কোন সিটে আছে?
        user_seat = None
        for seat in seats:
            if seat['user_id'] == user_id:
                user_seat = seat
                break

        # এডমিনের নাম ও ছবি users টেবিল থেকে আলাদা করে আনা
        admin_name = None
        admin_picture = None
        if room['admin_id']:
            admin_result = cassandra_session.execute("""
                SELECT name, profile_picture_url FROM users WHERE sub = %s
            """, (room['admin_id'],))
            admin_info = admin_result.one()
            if admin_info:
                admin_name = admin_info['name']
                admin_picture = admin_info['profile_picture_url']

        room_dict = {
            'id': str(room['id']),                     # ✅ স্ট্রিং কনভার্ট
            'admin_id': room['admin_id'],
            'room_name': room['room_name'],
            'is_active': room['is_active'],
            'total_seats': room['total_seats'],
            'created_at': room['created_at'],
            'admin_name': admin_name,
            'admin_picture': admin_picture
        }

        return render_template('room.html',
                               room=room_dict,
                               seats=seats,
                               user_id=user_id,
                               username=username,
                               profile_picture=profile_picture,
                               user_seat=user_seat,
                               is_admin=room['admin_id'] == user_id,
                               total_seats=room['total_seats'])

    except Exception as e:
        print(f"Error in room_page: {e}")
        traceback.print_exc()
        return "Error loading room", 500

@app.route('/check_room/<uuid:room_id>')
def check_room(room_id):
    cassandra_session = get_db()
    if not cassandra_session:
        return jsonify({'available': False, 'message': 'Database error'})

    try:
        room_result = cassandra_session.execute("""
            SELECT room_name, is_active FROM rooms WHERE id = %s
        """, (room_id,))

        room = room_result.one()
        if not room:
            return jsonify({'available': False, 'message': 'Room not found'})

        is_active_val = room['is_active']
        room_name_val = room['room_name']

        if is_active_val != 1:
            return jsonify({'available': False, 'message': 'Room is inactive'})

        seats_result = cassandra_session.execute("""
            SELECT user_id FROM room_seats WHERE room_id = %s
        """, (room_id,))

        occupied_seats = 0
        for seat in seats_result:
            if seat['user_id']:
                occupied_seats += 1

        if occupied_seats >= 10:
            return jsonify({'available': False, 'message': 'Room is full'})

        return jsonify({
            'available': True,
            'room_id': str(room_id),
            'room_name': room_name_val
        })

    except Exception as e:
        print(f"Error in check_room: {e}")
        traceback.print_exc()
        return jsonify({'available': False, 'message': "Error checking room"})

@app.route('/join_seat', methods=['POST'])
def join_seat():
    if 'user' not in session:
        return jsonify({'success': False, 'message': 'Login required'})

    data = request.json
    room_id_str = data.get('room_id')
    seat_number = data.get('seat_number')
    user_id = session['user']['sub']
    username = session['user']['name']
    profile_picture = session['user'].get('picture', 'https://via.placeholder.com/60')

    try:
        room_id = uuid.UUID(room_id_str)
    except:
        return jsonify({'success': False, 'message': 'Invalid room ID'})

    cassandra_session = get_db()
    if not cassandra_session:
        return jsonify({'success': False, 'message': 'Database connection error'})

    # Check if room exists and is active (int 1 ব্যবহার)
    room_result = cassandra_session.execute("""
        SELECT * FROM rooms WHERE id = %s AND is_active = %s ALLOW FILTERING
    """, (room_id, 1))
    if not room_result.one():
        return jsonify({'success': False, 'message': 'Room not found'})

    # Check if user is blocked
    blocked_result = cassandra_session.execute("""
        SELECT * FROM blocked_room_users WHERE room_id = %s AND user_id = %s ALLOW FILTERING
    """, (room_id, user_id))
    if blocked_result.one():
        return jsonify({'success': False, 'message': 'You are blocked from this room'})

    # Check if user is already in another seat
    existing_result = cassandra_session.execute("""
        SELECT * FROM room_seats WHERE room_id = %s AND user_id = %s ALLOW FILTERING
    """, (room_id, user_id))
    if existing_result.one():
        return jsonify({'success': False, 'message': 'You are already in this room'})

    # Check if seat is available
    seat_result = cassandra_session.execute("""
        SELECT * FROM room_seats WHERE room_id = %s AND seat_number = %s
    """, (room_id, seat_number))
    seat = seat_result.one()
    if seat and seat['user_id']:
        return jsonify({'success': False, 'message': 'Seat is already occupied'})

    # Join the seat (is_muted = 0)
    cassandra_session.execute("""
        UPDATE room_seats
        SET user_id = %s, username = %s, profile_picture_url = %s, joined_at = %s, is_muted = %s
        WHERE room_id = %s AND seat_number = %s
    """, (user_id, username, profile_picture, datetime.now(), 0, room_id, seat_number))

    return jsonify({'success': True, 'message': 'Joined seat successfully'})

@app.route('/debug_room/<uuid:room_id>')
def debug_room(room_id):
    cassandra_session = get_db()
    if not cassandra_session:
        return jsonify({'error': 'Database connection error'})

    seats_result = cassandra_session.execute("""
        SELECT * FROM room_seats WHERE room_id = %s ORDER BY seat_number
    """, (room_id,))

    result = [dict(seat) for seat in seats_result]
    return jsonify({'seats': result, 'count': len(result)})

@app.route('/leave_seat', methods=['POST'])
def leave_seat():
    if 'user' not in session:
        return jsonify({'success': False, 'message': 'Login required'})

    data = request.json
    room_id_str = data.get('room_id')
    seat_number = data.get('seat_number')
    user_id = session['user']['sub']

    try:
        room_id = uuid.UUID(room_id_str)
    except:
        return jsonify({'success': False, 'message': 'Invalid room ID'})

    cassandra_session = get_db()
    if not cassandra_session:
        return jsonify({'success': False, 'message': 'Database connection error'})

    # Leave seat (is_muted = 0, user_id = None)
    cassandra_session.execute("""
        UPDATE room_seats
        SET user_id = %s, username = %s, profile_picture_url = %s, joined_at = %s, is_muted = %s
        WHERE room_id = %s AND seat_number = %s
    """, (None, None, None, None, 0, room_id, seat_number))

    return jsonify({'success': True, 'message': 'Left seat successfully'})

@app.route('/kick_user', methods=['POST'])
def kick_user():
    if 'user' not in session:
        return jsonify({'success': False, 'message': 'Login required'})

    data = request.json
    room_id_str = data.get('room_id')
    seat_number = data.get('seat_number')
    admin_id = session['user']['sub']

    try:
        room_id = uuid.UUID(room_id_str)
    except:
        return jsonify({'success': False, 'message': 'Invalid room ID'})

    cassandra_session = get_db()
    if not cassandra_session:
        return jsonify({'success': False, 'message': 'Database connection error'})

    # Check if admin (int 1)
    room_result = cassandra_session.execute("""
        SELECT * FROM rooms WHERE id = %s AND admin_id = %s ALLOW FILTERING
    """, (room_id, admin_id))
    if not room_result.one():
        return jsonify({'success': False, 'message': 'Only admin can kick users'})

    # Get seat info
    seat_result = cassandra_session.execute("""
        SELECT * FROM room_seats WHERE room_id = %s AND seat_number = %s
    """, (room_id, seat_number))
    seat = seat_result.one()
    if not seat or not seat['user_id']:
        return jsonify({'success': False, 'message': 'Seat is empty'})

    target_user_id = seat['user_id']

    # Add to blocked list
    cassandra_session.execute("""
        INSERT INTO blocked_room_users (room_id, user_id, blocked_at)
        VALUES (%s, %s, %s)
    """, (room_id, target_user_id, datetime.now()))

    # Clear seat (is_muted = 0)
    cassandra_session.execute("""
        UPDATE room_seats
        SET user_id = %s, username = %s, profile_picture_url = %s, joined_at = %s, is_muted = %s
        WHERE room_id = %s AND seat_number = %s
    """, (None, None, None, None, 0, room_id, seat_number))

    # Kick user via socket
    room_id_str = str(room_id)
    if room_id_str in room_participants and target_user_id in room_participants[room_id_str]:
        target_sid = room_participants[room_id_str][target_user_id]['sid']
        socketio.emit('kicked_out', {'url': '/home'}, room=target_sid)

    socketio.emit('refresh_seats', room=room_id_str)
    return jsonify({'success': True})

@app.route('/close_room', methods=['POST'])
def close_room():
    if 'user' not in session:
        return jsonify({'success': False, 'message': 'Login required'})

    data = request.json
    room_id_str = data.get('room_id')
    user_id = session['user']['sub']

    try:
        room_id = uuid.UUID(room_id_str)
    except:
        return jsonify({'success': False, 'message': 'Invalid room ID'})

    cassandra_session = get_db()
    if not cassandra_session:
        return jsonify({'success': False, 'message': 'Database connection error'})

    # Check if admin
    room_result = cassandra_session.execute("""
        SELECT * FROM rooms WHERE id = %s AND admin_id = %s ALLOW FILTERING
    """, (room_id, user_id))
    if not room_result.one():
        return jsonify({'success': False, 'message': 'Only admin can close the room'})

    # Deactivate room (is_active = 0)
    cassandra_session.execute("""
        UPDATE rooms SET is_active = %s WHERE id = %s
    """, (0, room_id))

    # Delete all seats
    cassandra_session.execute("""
        DELETE FROM room_seats WHERE room_id = %s
    """, (room_id,))

    # Delete blocked users
    cassandra_session.execute("""
        DELETE FROM blocked_room_users WHERE room_id = %s
    """, (room_id,))

    return jsonify({'success': True, 'message': 'Room closed successfully'})

@app.route('/check_session')
def check_session():
    if 'user' in session:
        return jsonify({
            'logged_in': True,
            'user': session['user']
        })
    return jsonify({'logged_in': False})

@app.route('/get_active_rooms')
def get_active_rooms():
    cassandra_session = get_db()
    if not cassandra_session:
        return jsonify({'rooms': []})

    try:
        rooms_result = cassandra_session.execute("""
            SELECT * FROM rooms
            WHERE is_active = %s ALLOW FILTERING
        """, (1,))

        rooms_list = []
        for room in rooms_result:
            seats_result = cassandra_session.execute("""
                SELECT * FROM room_seats
                WHERE room_id = %s ALLOW FILTERING
            """, (room['id'],))

            participant_count = 0
            seats = []

            for seat in seats_result:
                if seat['user_id']:
                    participant_count += 1

                user_info = None
                if seat['user_id']:
                    user_result = cassandra_session.execute("""
                        SELECT name, profile_picture_url FROM users WHERE sub = %s
                    """, (seat['user_id'],))
                    user_info = user_result.one()

                seats.append({
                    'seat_number': seat['seat_number'],
                    'user_id': seat['user_id'],
                    'username': user_info['name'] if user_info else seat['username'],
                    'profile_picture_url': user_info['profile_picture_url'] if user_info else seat['profile_picture_url'],
                    'is_muted': bool(seat['is_muted']) if seat['is_muted'] is not None else False
                })

            admin_info = None
            if room['admin_id']:
                admin_result = cassandra_session.execute("""
                    SELECT name, profile_picture_url FROM users WHERE sub = %s
                """, (room['admin_id'],))
                admin_info = admin_result.one()

            rooms_list.append({
                'id': str(room['id']),
                'room_name': room['room_name'],
                'admin_id': room['admin_id'],
                'admin_name': admin_info['name'] if admin_info else None,
                'admin_picture': admin_info['profile_picture_url'] if admin_info else 'https://via.placeholder.com/60',
                'created_at': room['created_at'].isoformat() if room['created_at'] else None,
                'is_active': bool(room['is_active']) if room['is_active'] is not None else False,
                'participant_count': participant_count,
                'seats': seats
            })

        return jsonify({'rooms': rooms_list})

    except Exception as e:
        print(f"Error in get_active_rooms: {e}")
        traceback.print_exc()
        return jsonify({'rooms': [], 'error': str(e)})

@app.route('/room_details/<uuid:room_id>')
def room_details(room_id):
    cassandra_session = get_db()
    if not cassandra_session:
        return jsonify({'error': 'Database error'}), 500

    try:
        # রুমের তথ্য
        room_result = cassandra_session.execute("""
            SELECT id, room_name, admin_id, created_at, is_active
            FROM rooms WHERE id = %s
        """, (room_id,))

        room = room_result.one()
        if not room:
            return jsonify({'error': 'Room not found'}), 404

        # এডমিন তথ্য আলাদা কোয়েরি
        admin_info = None
        if room['admin_id']:
            admin_result = cassandra_session.execute("""
                SELECT name, profile_picture_url FROM users WHERE sub = %s
            """, (room['admin_id'],))
            admin_info = admin_result.one()

        # participants: room_seats থেকে যাদের user_id NOT NULL
        participants_result = cassandra_session.execute("""
            SELECT seat_number, user_id, is_muted
            FROM room_seats
            WHERE room_id = %s AND user_id IS NOT NULL ALLOW FILTERING
        """, (room_id,))

        participants = []
        for p in participants_result:
            # প্রতিটি participant-এর জন্য users থেকে নাম/ছবি (আলাদা কোয়েরি)
            user_info = None
            if p['user_id']:
                user_res = cassandra_session.execute("""
                    SELECT name, profile_picture_url FROM users WHERE sub = %s
                """, (p['user_id'],))
                user_info = user_res.one()
            participants.append({
                'user_id': p['user_id'],
                'username': user_info['name'] if user_info else None,
                'profile_picture_url': user_info['profile_picture_url'] if user_info else None,
                'seat_number': p['seat_number'],
                'is_muted': bool(p['is_muted']) if p['is_muted'] is not None else False
            })

        return jsonify({
            'room_id': str(room['id']),
            'room_name': room['room_name'],
            'admin_id': room['admin_id'],
            'admin_name': admin_info['name'] if admin_info else None,
            'admin_picture': admin_info['profile_picture_url'] if admin_info else None,
            'created_at': room['created_at'].isoformat() if room['created_at'] else None,
            'is_active': bool(room['is_active']) if room['is_active'] is not None else False,
            'participants_count': len(participants),
            'participants': participants
        })

    except Exception as e:
        print(f"Error in room_details: {e}")
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500

@app.route('/api/check_session', methods=['GET'])
def api_check_session():
    """JSON format এ সেশন তথ্য রিটার্ন করবে"""
    if 'user' in session:
        user_data = session['user']
        return jsonify({
            'logged_in': True,
            'user': {
                'sub': user_data.get('sub'),
                'name': user_data.get('name'),
                'email': user_data.get('email'),
                'picture': user_data.get('picture', 'https://via.placeholder.com/60')
            }
        })
    else:
        return jsonify({
            'logged_in': False,
            'user': None
        })

@app.route('/get_room_status/<uuid:room_id>')
def get_room_status(room_id):
    cassandra_session = get_db()
    if not cassandra_session:
        return jsonify({'seats': [], 'room_active': False})

    try:
        # সিটের তথ্য (JOIN ছাড়া)
        seats_result = cassandra_session.execute("""
            SELECT seat_number, user_id, is_muted, username, profile_picture_url
            FROM room_seats
            WHERE room_id = %s
            ORDER BY seat_number ALLOW FILTERING
        """, (room_id,))

        seats_list = []
        for seat in seats_result:
            seats_list.append({
                'seat_number': seat['seat_number'],
                'user_id': seat['user_id'],
                'username': seat['username'],
                'profile_picture_url': seat['profile_picture_url'],
                'is_muted': bool(seat['is_muted']) if seat['is_muted'] is not None else False
            })

        # রুমের সক্রিয়তা
        room_result = cassandra_session.execute("""
            SELECT is_active FROM rooms WHERE id = %s
        """, (room_id,))
        room = room_result.one()
        room_active = bool(room['is_active']) if room else False

        return jsonify({
            'success': True,
            'seats': seats_list,
            'room_active': room_active
        })

    except Exception as e:
        print(f"Error in get_room_status: {e}")
        traceback.print_exc()
        return jsonify({
            'success': False,
            'seats': [],
            'room_active': False,
            'error': str(e)
        }), 500

@app.route('/update_seat_count', methods=['POST'])
def update_seat_count():
    if 'user' not in session:
        return jsonify({'success': False, 'message': 'Login required'})

    data = request.json
    room_id_str = data.get('room_id')
    new_count = data.get('seat_count')
    user_id = session['user']['sub']

    if not room_id_str or not new_count:
        return jsonify({'success': False, 'message': 'Invalid data'})

    try:
        new_count = int(new_count)
        if new_count < 1 or new_count > 30:
            return jsonify({'success': False, 'message': 'Seat count must be between 1 and 30'})
        room_id = uuid.UUID(room_id_str)
    except:
        return jsonify({'success': False, 'message': 'Invalid number or room ID'})

    cassandra_session = get_db()
    if not cassandra_session:
        return jsonify({'success': False, 'message': 'Database error'})

    # Check if admin
    room_result = cassandra_session.execute("""
        SELECT * FROM rooms WHERE id = %s AND admin_id = %s ALLOW FILTERING
    """, (room_id, user_id))
    if not room_result.one():
        return jsonify({'success': False, 'message': 'Only admin can change seat count'})

    # ✅ FIXED: প্রথমে সব সিট বের করি, তারপর Python-এ occupied count করি
    seats_result = cassandra_session.execute("""
        SELECT user_id FROM room_seats WHERE room_id = %s
    """, (room_id,))

    occupied = 0
    for seat in seats_result:
        if seat['user_id']:  # Python level check (এখানে IS NOT NULL এর দরকার নেই)
            occupied += 1

    if new_count < occupied:
        return jsonify({
            'success': False,
            'message': f'Cannot reduce to {new_count} seats because {occupied} seats are already occupied'
        })

    # Update total seats
    cassandra_session.execute("""
        UPDATE rooms SET total_seats = %s WHERE id = %s
    """, (new_count, room_id))

    # Get current seats count
    current_result = cassandra_session.execute("""
        SELECT COUNT(*) as count FROM room_seats WHERE room_id = %s
    """, (room_id,))
    current_seats = current_result.one()['count'] if current_result else 0

    # Add new seats if needed (is_muted = 0)
    if new_count > current_seats:
        for seat_num in range(current_seats + 1, new_count + 1):
            cassandra_session.execute("""
                INSERT INTO room_seats (room_id, seat_number, user_id, username, profile_picture_url, is_muted)
                VALUES (%s, %s, %s, %s, %s, %s)
            """, (room_id, seat_num, None, None, None, 0))

    # Delete extra seats if needed (seat_number > new_count)
    elif new_count < current_seats:
        cassandra_session.execute("""
            DELETE FROM room_seats
            WHERE room_id = %s AND seat_number > %s
        """, (room_id, new_count))

    return jsonify({'success': True, 'message': f'Seat count updated to {new_count}'})

def run_local():
    init_db()
    app.config["BASE_URL"] = "http://localhost:5000"
    socketio.run(app, host="0.0.0.0", port=8080)

# === Entry Point ===
if __name__ == "__main__":
    run_local()
