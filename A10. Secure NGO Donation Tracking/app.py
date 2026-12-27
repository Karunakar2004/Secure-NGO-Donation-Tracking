import os
from datetime import datetime, timedelta
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, flash, session, jsonify
from flask_sqlalchemy import SQLAlchemy
from flask_jwt_extended import JWTManager, create_access_token, jwt_required, get_jwt_identity, verify_jwt_in_request, set_access_cookies, unset_jwt_cookies
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1)
app.config['SECRET_KEY'] = os.environ.get('SESSION_SECRET', 'ngo-secure-key-2024')
app.config['SQLALCHEMY_DATABASE_URI'] = os.environ.get(
    'DATABASE_URL',
    'sqlite:///charity_guard.db'   
)
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['JWT_SECRET_KEY'] = os.environ.get('SESSION_SECRET', 'jwt-secret-key-2024')
app.config['JWT_ACCESS_TOKEN_EXPIRES'] = timedelta(hours=24)
app.config['JWT_TOKEN_LOCATION'] = ['cookies']

# --- MODIFIED COOKIE SECURITY CONFIGURATION FOR DEVELOPMENT FLEXIBILITY ---
is_production = os.environ.get('REPLIT_DEPLOYMENT', '0') == '1'
is_replit = os.environ.get('REPL_ID') is not None
# Use secure cookies only when deployed to production/replit where HTTPS is available
use_secure_cookies = is_production or is_replit

app.config['JWT_COOKIE_SECURE'] = use_secure_cookies
app.config['JWT_COOKIE_CSRF_PROTECT'] = use_secure_cookies
# Set SameSite to 'Lax' for non-secure to avoid browser rejection of SameSite=None on HTTP
app.config['JWT_COOKIE_SAMESITE'] = 'None' if use_secure_cookies else 'Lax'
app.config['JWT_ACCESS_COOKIE_NAME'] = 'access_token'
app.config['JWT_ACCESS_COOKIE_PATH'] = '/'
app.config['SESSION_COOKIE_SECURE'] = use_secure_cookies
app.config['SESSION_COOKIE_SAMESITE'] = 'None' if use_secure_cookies else 'Lax'
app.config['SESSION_COOKIE_HTTPONLY'] = True
# --------------------------------------------------------------------------

db = SQLAlchemy(app)
jwt = JWTManager(app)

class NFSA(db.Model):
    __tablename__ = 'nfsa'
    id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    organization_name = db.Column(db.String(150), nullable=False)
    designation = db.Column(db.String(100), nullable=False)
    phone = db.Column(db.String(20), nullable=False)
    employee_id = db.Column(db.String(50), nullable=False)
    is_verified = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class Donor(db.Model):
    __tablename__ = 'donors'
    id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    phone = db.Column(db.String(20), nullable=False)
    address = db.Column(db.Text, nullable=False)
    id_type = db.Column(db.String(50), nullable=False)
    id_number = db.Column(db.String(100), nullable=False)
    pan_number = db.Column(db.String(20))
    is_verified = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    donations = db.relationship('Donation', backref='donor', lazy=True)

class Beneficiary(db.Model):
    __tablename__ = 'beneficiaries'
    id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    phone = db.Column(db.String(20), nullable=False)
    address = db.Column(db.Text, nullable=False)
    need_category = db.Column(db.String(100), nullable=False)
    family_members = db.Column(db.Integer, default=1)
    monthly_income = db.Column(db.Float, default=0)
    verification_document = db.Column(db.String(100))
    is_verified = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    allocations = db.relationship('Allocation', backref='beneficiary', lazy=True)
    utilization_reports = db.relationship('UtilizationReport', backref='beneficiary', lazy=True)

class Donation(db.Model):
    __tablename__ = 'donations'
    id = db.Column(db.Integer, primary_key=True)
    donor_id = db.Column(db.Integer, db.ForeignKey('donors.id'), nullable=False)
    amount = db.Column(db.Float, nullable=False)
    purpose = db.Column(db.String(200), nullable=False)
    payment_method = db.Column(db.String(50), nullable=False)
    transaction_id = db.Column(db.String(100), unique=True, nullable=False)
    status = db.Column(db.String(20), default='completed')
    allocated_amount = db.Column(db.Float, default=0)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    allocations = db.relationship('Allocation', backref='donation', lazy=True)

class Allocation(db.Model):
    __tablename__ = 'allocations'
    id = db.Column(db.Integer, primary_key=True)
    donation_id = db.Column(db.Integer, db.ForeignKey('donations.id'), nullable=False)
    beneficiary_id = db.Column(db.Integer, db.ForeignKey('beneficiaries.id'), nullable=False)
    amount = db.Column(db.Float, nullable=False)
    purpose = db.Column(db.String(200), nullable=False)
    status = db.Column(db.String(20), default='pending')
    approved_by = db.Column(db.Integer, db.ForeignKey('nfsa.id'))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    disbursed_at = db.Column(db.DateTime)
    utilization_reports = db.relationship('UtilizationReport', backref='allocation', lazy=True)

class UtilizationReport(db.Model):
    __tablename__ = 'utilization_reports'
    id = db.Column(db.Integer, primary_key=True)
    allocation_id = db.Column(db.Integer, db.ForeignKey('allocations.id'), nullable=False)
    beneficiary_id = db.Column(db.Integer, db.ForeignKey('beneficiaries.id'), nullable=False)
    amount_used = db.Column(db.Float, nullable=False)
    description = db.Column(db.Text, nullable=False)
    receipt_reference = db.Column(db.String(100))
    status = db.Column(db.String(20), default='submitted')
    verified_by = db.Column(db.Integer, db.ForeignKey('nfsa.id'))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    verified_at = db.Column(db.DateTime)

class AuditLog(db.Model):
    __tablename__ = 'audit_logs'
    id = db.Column(db.Integer, primary_key=True)
    action = db.Column(db.String(100), nullable=False)
    user_type = db.Column(db.String(20), nullable=False)
    user_id = db.Column(db.Integer, nullable=False)
    details = db.Column(db.Text)
    ip_address = db.Column(db.String(50))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

def log_action(action, user_type, user_id, details=None):
    log = AuditLog(
        action=action,
        user_type=user_type,
        user_id=user_id,
        details=details,
        ip_address=request.remote_addr
    )
    db.session.add(log)
    db.session.commit()

def generate_transaction_id():
    import random
    import string
    return 'TXN' + ''.join(random.choices(string.ascii_uppercase + string.digits, k=12))

def role_required(role):
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            identity = None
            try:
                verify_jwt_in_request()
                identity = get_jwt_identity()
            except Exception:
                if 'user_identity' in session:
                    identity = session['user_identity']
            
            if identity is None:
                flash('Please login to access this page.', 'warning')
                return redirect(url_for('home'))
            
            if identity.get('role') != role:
                flash('Access denied. Unauthorized role.', 'danger')
                return redirect(url_for('home'))
            return f(*args, **kwargs)
        return decorated_function
    return decorator

def get_current_identity():
    try:
        verify_jwt_in_request()
        return get_jwt_identity()
    except Exception:
        return session.get('user_identity')

@app.route('/')
def home():
    return render_template('home.html')

@app.route('/nfsa/signup', methods=['GET', 'POST'])
def nfsa_signup():
    if request.method == 'POST':
        full_name = request.form.get('full_name')
        email = request.form.get('email')
        password = request.form.get('password')
        organization_name = request.form.get('organization_name')
        designation = request.form.get('designation')
        phone = request.form.get('phone')
        employee_id = request.form.get('employee_id')
        
        if NFSA.query.filter_by(email=email).first():
            flash('Email already registered.', 'danger')
            return redirect(url_for('nfsa_signup'))
        
        nfsa = NFSA(
            full_name=full_name,
            email=email,
            password_hash=generate_password_hash(password),
            organization_name=organization_name,
            designation=designation,
            phone=phone,
            employee_id=employee_id
        )
        db.session.add(nfsa)
        db.session.commit()
        log_action('NFSA_SIGNUP', 'nfsa', nfsa.id, f'New NFSA registered: {email}')
        flash('Registration successful! Please login.', 'success')
        return redirect(url_for('nfsa_login'))
    return render_template('nfsa/signup.html')

@app.route('/nfsa/login', methods=['GET', 'POST'])
def nfsa_login():
    if request.method == 'POST':
        email = request.form.get('email')
        password = request.form.get('password')
        
        nfsa = NFSA.query.filter_by(email=email).first()
        if nfsa and check_password_hash(nfsa.password_hash, password):
            identity = {'id': nfsa.id, 'role': 'nfsa', 'name': nfsa.full_name}
            access_token = create_access_token(identity=identity)
            session['user_identity'] = identity
            log_action('NFSA_LOGIN', 'nfsa', nfsa.id, 'Login successful')
            response = redirect(url_for('nfsa_dashboard'))
            set_access_cookies(response, access_token)
            return response
        flash('Invalid email or password.', 'danger')
    return render_template('nfsa/login.html')

@app.route('/nfsa/dashboard')
@role_required('nfsa')
def nfsa_dashboard():
    identity = get_current_identity()
    total_donations = db.session.query(db.func.sum(Donation.amount)).scalar() or 0
    total_allocated = db.session.query(db.func.sum(Allocation.amount)).filter(Allocation.status != 'rejected').scalar() or 0
    pending_allocations = Allocation.query.filter_by(status='pending').count()
    total_beneficiaries = Beneficiary.query.count()
    total_donors = Donor.query.count()
    unverified_donors = Donor.query.filter_by(is_verified=False).count()
    unverified_beneficiaries = Beneficiary.query.filter_by(is_verified=False).count()
    recent_donations = Donation.query.order_by(Donation.created_at.desc()).limit(5).all()
    
    return render_template('nfsa/dashboard.html', 
                         name=identity['name'],
                         total_donations=total_donations,
                         total_allocated=total_allocated,
                         pending_allocations=pending_allocations,
                         total_beneficiaries=total_beneficiaries,
                         total_donors=total_donors,
                         unverified_donors=unverified_donors,
                         unverified_beneficiaries=unverified_beneficiaries,
                         recent_donations=recent_donations)

@app.route('/nfsa/fund-allocation', methods=['GET', 'POST'])
@role_required('nfsa')
def nfsa_fund_allocation():
    identity = get_current_identity()
    if request.method == 'POST':
        donation_id = request.form.get('donation_id')
        beneficiary_id = request.form.get('beneficiary_id')
        amount = float(request.form.get('amount'))
        purpose = request.form.get('purpose')
        
        donation = Donation.query.get(donation_id)
        available = donation.amount - donation.allocated_amount
        
        if amount > available:
            flash('Allocation amount exceeds available funds.', 'danger')
        else:
            allocation = Allocation(
                donation_id=donation_id,
                beneficiary_id=beneficiary_id,
                amount=amount,
                purpose=purpose,
                status='approved',
                approved_by=identity['id'],
                disbursed_at=datetime.utcnow()
            )
            donation.allocated_amount += amount
            db.session.add(allocation)
            db.session.commit()
            log_action('FUND_ALLOCATION', 'nfsa', identity['id'], f'Allocated {amount} to beneficiary {beneficiary_id}')
            flash('Fund allocated successfully!', 'success')
        return redirect(url_for('nfsa_fund_allocation'))
    
    donations = Donation.query.filter(Donation.amount > Donation.allocated_amount).all()
    beneficiaries = Beneficiary.query.filter_by(is_verified=True).all()
    allocations = Allocation.query.order_by(Allocation.created_at.desc()).all()
    return render_template('nfsa/fund_allocation.html', 
                         name=identity['name'],
                         donations=donations, 
                         beneficiaries=beneficiaries,
                         allocations=allocations)

@app.route('/nfsa/beneficiary-verification', methods=['GET', 'POST'])
@role_required('nfsa')
def nfsa_beneficiary_verification():
    identity = get_current_identity()
    if request.method == 'POST':
        beneficiary_id = request.form.get('beneficiary_id')
        action = request.form.get('action')
        
        beneficiary = Beneficiary.query.get(beneficiary_id)
        if action == 'verify':
            beneficiary.is_verified = True
            log_action('BENEFICIARY_VERIFIED', 'nfsa', identity['id'], f'Verified beneficiary {beneficiary_id}')
            flash(f'{beneficiary.full_name} has been verified.', 'success')
        elif action == 'reject':
            beneficiary.is_verified = False
            log_action('BENEFICIARY_REJECTED', 'nfsa', identity['id'], f'Rejected beneficiary {beneficiary_id}')
            flash(f'{beneficiary.full_name} verification rejected.', 'warning')
        db.session.commit()
        return redirect(url_for('nfsa_beneficiary_verification'))
    
    beneficiaries = Beneficiary.query.order_by(Beneficiary.is_verified, Beneficiary.created_at.desc()).all()
    return render_template('nfsa/beneficiary_verification.html', 
                         name=identity['name'],
                         beneficiaries=beneficiaries)

@app.route('/nfsa/donor-verification', methods=['GET', 'POST'])
@role_required('nfsa')
def nfsa_donor_verification():
    identity = get_current_identity()
    if request.method == 'POST':
        donor_id = request.form.get('donor_id')
        action = request.form.get('action')
        
        donor = Donor.query.get(donor_id)
        if action == 'verify':
            donor.is_verified = True
            log_action('DONOR_VERIFIED', 'nfsa', identity['id'], f'Verified donor {donor_id}')
            flash(f'{donor.full_name} has been verified.', 'success')
        elif action == 'reject':
            donor.is_verified = False
            log_action('DONOR_REJECTED', 'nfsa', identity['id'], f'Rejected donor {donor_id}')
            flash(f'{donor.full_name} verification rejected.', 'warning')
        db.session.commit()
        return redirect(url_for('nfsa_donor_verification'))
    
    donors = Donor.query.order_by(Donor.is_verified, Donor.created_at.desc()).all()
    return render_template('nfsa/donor_verification.html', 
                         name=identity['name'],
                         donors=donors)

@app.route('/nfsa/financial-reports')
@role_required('nfsa')
def nfsa_financial_reports():
    identity = get_current_identity()
    
    total_donations = db.session.query(db.func.sum(Donation.amount)).scalar() or 0
    total_allocated = db.session.query(db.func.sum(Allocation.amount)).filter(Allocation.status == 'approved').scalar() or 0
    total_utilized = db.session.query(db.func.sum(UtilizationReport.amount_used)).filter(UtilizationReport.status == 'verified').scalar() or 0
    
    donations_by_purpose = db.session.query(
        Donation.purpose, db.func.sum(Donation.amount)
    ).group_by(Donation.purpose).all()
    
    allocations_by_category = db.session.query(
        Beneficiary.need_category, db.func.sum(Allocation.amount)
    ).join(Beneficiary).group_by(Beneficiary.need_category).all()
    
    recent_logs = AuditLog.query.order_by(AuditLog.created_at.desc()).limit(20).all()
    
    return render_template('nfsa/financial_reports.html',
                         name=identity['name'],
                         total_donations=total_donations,
                         total_allocated=total_allocated,
                         total_utilized=total_utilized,
                         donations_by_purpose=donations_by_purpose,
                         allocations_by_category=allocations_by_category,
                         recent_logs=recent_logs)

@app.route('/donor/signup', methods=['GET', 'POST'])
def donor_signup():
    if request.method == 'POST':
        full_name = request.form.get('full_name')
        email = request.form.get('email')
        password = request.form.get('password')
        phone = request.form.get('phone')
        address = request.form.get('address')
        id_type = request.form.get('id_type')
        id_number = request.form.get('id_number')
        pan_number = request.form.get('pan_number')
        
        if Donor.query.filter_by(email=email).first():
            flash('Email already registered.', 'danger')
            return redirect(url_for('donor_signup'))
        
        donor = Donor(
            full_name=full_name,
            email=email,
            password_hash=generate_password_hash(password),
            phone=phone,
            address=address,
            id_type=id_type,
            id_number=id_number,
            pan_number=pan_number
        )
        db.session.add(donor)
        db.session.commit()
        log_action('DONOR_SIGNUP', 'donor', donor.id, f'New donor registered: {email}')
        flash('Registration successful! Please wait for verification before donating.', 'success')
        return redirect(url_for('donor_login'))
    return render_template('donor/signup.html')

@app.route('/donor/login', methods=['GET', 'POST'])
def donor_login():
    if request.method == 'POST':
        email = request.form.get('email')
        password = request.form.get('password')
        
        donor = Donor.query.filter_by(email=email).first()
        if donor and check_password_hash(donor.password_hash, password):
            identity = {'id': donor.id, 'role': 'donor', 'name': donor.full_name, 'verified': donor.is_verified}
            access_token = create_access_token(identity=identity)
            session['user_identity'] = identity
            log_action('DONOR_LOGIN', 'donor', donor.id, 'Login successful')
            response = redirect(url_for('donor_dashboard'))
            set_access_cookies(response, access_token)
            return response
        flash('Invalid email or password.', 'danger')
    return render_template('donor/login.html')

@app.route('/donor/dashboard')
@role_required('donor')
def donor_dashboard():
    identity = get_current_identity()
    donor = Donor.query.get(identity['id'])
    total_donated = db.session.query(db.func.sum(Donation.amount)).filter_by(donor_id=identity['id']).scalar() or 0
    donation_count = Donation.query.filter_by(donor_id=identity['id']).count()
    recent_donations = Donation.query.filter_by(donor_id=identity['id']).order_by(Donation.created_at.desc()).limit(5).all()
    
    return render_template('donor/dashboard.html',
                         name=identity['name'],
                         donor=donor,
                         total_donated=total_donated,
                         donation_count=donation_count,
                         recent_donations=recent_donations)

@app.route('/donor/make-donation', methods=['GET', 'POST'])
@role_required('donor')
def donor_make_donation():
    identity = get_current_identity()
    donor = Donor.query.get(identity['id'])
    
    if not donor.is_verified:
        flash('Your account is pending verification. Please wait for admin approval.', 'warning')
        return redirect(url_for('donor_dashboard'))
    
    if request.method == 'POST':
        amount = float(request.form.get('amount'))
        purpose = request.form.get('purpose')
        payment_method = request.form.get('payment_method')
        
        donation = Donation(
            donor_id=identity['id'],
            amount=amount,
            purpose=purpose,
            payment_method=payment_method,
            transaction_id=generate_transaction_id(),
            status='completed'
        )
        db.session.add(donation)
        db.session.commit()
        log_action('DONATION_MADE', 'donor', identity['id'], f'Donated {amount} for {purpose}')
        flash(f'Thank you! Your donation of ₹{amount:,.2f} has been received.', 'success')
        return redirect(url_for('donor_donation_history'))
    
    return render_template('donor/make_donation.html', name=identity['name'], donor=donor)

@app.route('/donor/donation-history')
@role_required('donor')
def donor_donation_history():
    identity = get_current_identity()
    donations = Donation.query.filter_by(donor_id=identity['id']).order_by(Donation.created_at.desc()).all()
    
    donation_data = []
    for d in donations:
        allocations = Allocation.query.filter_by(donation_id=d.id).all()
        utilization = 0
        for a in allocations:
            util = db.session.query(db.func.sum(UtilizationReport.amount_used)).filter_by(allocation_id=a.id, status='verified').scalar() or 0
            utilization += util
        donation_data.append({
            'donation': d,
            'allocations': allocations,
            'utilization': utilization,
            'utilization_percent': (utilization / d.amount * 100) if d.amount > 0 else 0
        })
    
    return render_template('donor/donation_history.html', name=identity['name'], donation_data=donation_data)

@app.route('/donor/impact-reports')
@role_required('donor')
def donor_impact_reports():
    identity = get_current_identity()
    
    donations = Donation.query.filter_by(donor_id=identity['id']).all()
    total_donated = sum(d.amount for d in donations)
    total_allocated = sum(d.allocated_amount for d in donations)
    
    beneficiaries_helped = db.session.query(db.func.count(db.distinct(Allocation.beneficiary_id))).join(Donation).filter(Donation.donor_id == identity['id']).scalar() or 0
    
    impact_by_category = db.session.query(
        Beneficiary.need_category, db.func.sum(Allocation.amount)
    ).join(Allocation).join(Donation).filter(Donation.donor_id == identity['id']).group_by(Beneficiary.need_category).all()
    
    return render_template('donor/impact_reports.html',
                         name=identity['name'],
                         total_donated=total_donated,
                         total_allocated=total_allocated,
                         beneficiaries_helped=beneficiaries_helped,
                         impact_by_category=impact_by_category)

@app.route('/beneficiary/signup', methods=['GET', 'POST'])
def beneficiary_signup():
    if request.method == 'POST':
        full_name = request.form.get('full_name')
        email = request.form.get('email')
        password = request.form.get('password')
        phone = request.form.get('phone')
        address = request.form.get('address')
        need_category = request.form.get('need_category')
        family_members = int(request.form.get('family_members', 1))
        monthly_income = float(request.form.get('monthly_income', 0))
        verification_document = request.form.get('verification_document')
        
        if Beneficiary.query.filter_by(email=email).first():
            flash('Email already registered.', 'danger')
            return redirect(url_for('beneficiary_signup'))
        
        beneficiary = Beneficiary(
            full_name=full_name,
            email=email,
            password_hash=generate_password_hash(password),
            phone=phone,
            address=address,
            need_category=need_category,
            family_members=family_members,
            monthly_income=monthly_income,
            verification_document=verification_document
        )
        db.session.add(beneficiary)
        db.session.commit()
        log_action('BENEFICIARY_SIGNUP', 'beneficiary', beneficiary.id, f'New beneficiary registered: {email}')
        flash('Registration successful! Please wait for verification.', 'success')
        return redirect(url_for('beneficiary_login'))
    return render_template('beneficiary/signup.html')

@app.route('/beneficiary/login', methods=['GET', 'POST'])
def beneficiary_login():
    if request.method == 'POST':
        email = request.form.get('email')
        password = request.form.get('password')
        
        beneficiary = Beneficiary.query.filter_by(email=email).first()
        if beneficiary and check_password_hash(beneficiary.password_hash, password):
            identity = {'id': beneficiary.id, 'role': 'beneficiary', 'name': beneficiary.full_name, 'verified': beneficiary.is_verified}
            access_token = create_access_token(identity=identity)
            session['user_identity'] = identity
            log_action('BENEFICIARY_LOGIN', 'beneficiary', beneficiary.id, 'Login successful')
            response = redirect(url_for('beneficiary_dashboard'))
            set_access_cookies(response, access_token)
            return response
        flash('Invalid email or password.', 'danger')
    return render_template('beneficiary/login.html')

@app.route('/beneficiary/dashboard')
@role_required('beneficiary')
def beneficiary_dashboard():
    identity = get_current_identity()
    beneficiary = Beneficiary.query.get(identity['id'])
    
    total_received = db.session.query(db.func.sum(Allocation.amount)).filter_by(beneficiary_id=identity['id'], status='approved').scalar() or 0
    total_utilized = db.session.query(db.func.sum(UtilizationReport.amount_used)).filter_by(beneficiary_id=identity['id'], status='verified').scalar() or 0
    pending_reports = UtilizationReport.query.filter_by(beneficiary_id=identity['id'], status='submitted').count()
    
    recent_allocations = Allocation.query.filter_by(beneficiary_id=identity['id']).order_by(Allocation.created_at.desc()).limit(5).all()
    
    return render_template('beneficiary/dashboard.html',
                         name=identity['name'],
                         beneficiary=beneficiary,
                         total_received=total_received,
                         total_utilized=total_utilized,
                         pending_reports=pending_reports,
                         recent_allocations=recent_allocations)

@app.route('/beneficiary/allocated-funds')
@role_required('beneficiary')
def beneficiary_allocated_funds():
    identity = get_current_identity()
    allocations = Allocation.query.filter_by(beneficiary_id=identity['id']).order_by(Allocation.created_at.desc()).all()
    
    allocation_data = []
    for a in allocations:
        utilized = db.session.query(db.func.sum(UtilizationReport.amount_used)).filter_by(allocation_id=a.id).scalar() or 0
        allocation_data.append({
            'allocation': a,
            'utilized': utilized,
            'remaining': a.amount - utilized,
            'percent_used': (utilized / a.amount * 100) if a.amount > 0 else 0
        })
    
    return render_template('beneficiary/allocated_funds.html', name=identity['name'], allocation_data=allocation_data)

@app.route('/beneficiary/submit-utilization', methods=['GET', 'POST'])
@role_required('beneficiary')
def beneficiary_submit_utilization():
    identity = get_current_identity()
    
    if request.method == 'POST':
        allocation_id = request.form.get('allocation_id')
        amount_used = float(request.form.get('amount_used'))
        description = request.form.get('description')
        receipt_reference = request.form.get('receipt_reference')
        
        allocation = Allocation.query.get(allocation_id)
        utilized = db.session.query(db.func.sum(UtilizationReport.amount_used)).filter_by(allocation_id=allocation_id).scalar() or 0
        remaining = allocation.amount - utilized
        
        if amount_used > remaining:
            flash('Amount exceeds remaining allocation.', 'danger')
        else:
            report = UtilizationReport(
                allocation_id=allocation_id,
                beneficiary_id=identity['id'],
                amount_used=amount_used,
                description=description,
                receipt_reference=receipt_reference
            )
            db.session.add(report)
            db.session.commit()
            log_action('UTILIZATION_SUBMITTED', 'beneficiary', identity['id'], f'Submitted utilization of {amount_used}')
            flash('Utilization report submitted successfully!', 'success')
        return redirect(url_for('beneficiary_submit_utilization'))
    
    allocations = Allocation.query.filter_by(beneficiary_id=identity['id'], status='approved').all()
    allocation_options = []
    for a in allocations:
        utilized = db.session.query(db.func.sum(UtilizationReport.amount_used)).filter_by(allocation_id=a.id).scalar() or 0
        remaining = a.amount - utilized
        if remaining > 0:
            allocation_options.append({'allocation': a, 'remaining': remaining})
    
    reports = UtilizationReport.query.filter_by(beneficiary_id=identity['id']).order_by(UtilizationReport.created_at.desc()).all()
    
    return render_template('beneficiary/submit_utilization.html', 
                         name=identity['name'],
                         allocation_options=allocation_options,
                         reports=reports)

@app.route('/beneficiary/assistance-history')
@role_required('beneficiary')
def beneficiary_assistance_history():
    identity = get_current_identity()
    
    allocations = Allocation.query.filter_by(beneficiary_id=identity['id']).order_by(Allocation.created_at.desc()).all()
    reports = UtilizationReport.query.filter_by(beneficiary_id=identity['id']).order_by(UtilizationReport.created_at.desc()).all()
    
    total_received = sum(a.amount for a in allocations if a.status == 'approved')
    total_utilized = sum(r.amount_used for r in reports if r.status == 'verified')
    
    return render_template('beneficiary/assistance_history.html',
                         name=identity['name'],
                         allocations=allocations,
                         reports=reports,
                         total_received=total_received,
                         total_utilized=total_utilized)

@app.route('/logout')
def logout():
    response = redirect(url_for('home'))
    # Unset JWT cookies (access_token)
    unset_jwt_cookies(response)
    # Clear flask session
    session.pop('user_identity', None) 
    flash('You have been logged out.', 'info')
    return response

@app.route('/nfsa/verify-utilization', methods=['POST'])
@role_required('nfsa')
def verify_utilization():
    identity = get_current_identity()
    report_id = request.form.get('report_id')
    action = request.form.get('action')
    
    report = UtilizationReport.query.get(report_id)
    if action == 'verify':
        report.status = 'verified'
        report.verified_by = identity['id']
        report.verified_at = datetime.utcnow()
        log_action('UTILIZATION_VERIFIED', 'nfsa', identity['id'], f'Verified utilization report {report_id}')
        flash('Utilization report verified.', 'success')
    elif action == 'reject':
        report.status = 'rejected'
        log_action('UTILIZATION_REJECTED', 'nfsa', identity['id'], f'Rejected utilization report {report_id}')
        flash('Utilization report rejected.', 'warning')
    db.session.commit()
    
    return redirect(url_for('nfsa_financial_reports'))

with app.app_context():
    db.create_all()

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)