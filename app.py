"""
SAP SOD Analysis Web Application
Flask application with routes for importing roles, managing SOD rules, and running analysis.
"""

import os
import io
import json
import tempfile
import csv
from datetime import datetime
from flask import (
    Flask, render_template, request, redirect, url_for,
    flash, session, send_file, jsonify
)
import pandas as pd
from werkzeug.utils import secure_filename

import sod_engine

app = Flask(__name__)

@app.template_filter('format_number')
def format_number(value):
    try:
        return f'{int(value):,}'
    except (ValueError, TypeError):
        return value

app.secret_key = os.environ.get('SECRET_KEY', 'sap-sod-analysis-secret-key-change-in-prod')
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16 MB max upload
app.config['UPLOAD_FOLDER'] = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'uploads')

ALLOWED_EXTENSIONS = {'csv', 'xlsx', 'xls'}

# Session keys
SESSION_ROLES = 'roles_json'
SESSION_CUSTOM_RULES = 'custom_rules_json'
SESSION_RESULTS = 'results_json'
SESSION_ROLES_FILENAME = 'roles_filename'
SESSION_RULES_FILENAME = 'rules_filename'
SESSION_RULES_APPEND = 'rules_append'

# Temp file approach for large DataFrames (session has 4KB cookie limit)
TEMP_DIR = tempfile.gettempdir()


def allowed_file(filename: str) -> bool:
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS


def df_to_session_key(df: pd.DataFrame, key: str):
    """Save DataFrame to a temp file and store path in session."""
    tmp_path = os.path.join(TEMP_DIR, f'sod_{key}_{os.getpid()}.json')
    df.to_json(tmp_path, orient='records')
    session[key] = tmp_path


def df_from_session_key(key: str) -> pd.DataFrame | None:
    """Load DataFrame from temp file stored in session."""
    path = session.get(key)
    if path and os.path.exists(path):
        try:
            return pd.read_json(path, orient='records')
        except Exception:
            return None
    return None


def get_roles_df() -> pd.DataFrame | None:
    return df_from_session_key(SESSION_ROLES)


def get_custom_rules_df() -> pd.DataFrame | None:
    return df_from_session_key(SESSION_CUSTOM_RULES)


def get_results_df() -> pd.DataFrame | None:
    return df_from_session_key(SESSION_RESULTS)


def get_effective_rules_df() -> pd.DataFrame:
    """Return built-in rules merged with any custom rules."""
    builtin = sod_engine.load_default_rules()
    custom = get_custom_rules_df()
    if custom is not None and not custom.empty:
        append_mode = session.get(SESSION_RULES_APPEND, True)
        if append_mode:
            custom['Source'] = 'Custom'
            combined = pd.concat([builtin, custom], ignore_index=True)
            return combined
        else:
            custom['Source'] = 'Custom'
            return custom
    return builtin


# ─── Routes ────────────────────────────────────────────────────────────────────

@app.route('/')
def index():
    roles_df = get_roles_df()
    results_df = get_results_df()
    rules_df = get_effective_rules_df()
    stats = sod_engine.get_summary_stats(roles_df, rules_df, results_df)
    roles_loaded = roles_df is not None and not roles_df.empty
    results_ready = results_df is not None and not results_df.empty
    custom_rules_loaded = get_custom_rules_df() is not None
    return render_template(
        'index.html',
        stats=stats,
        roles_loaded=roles_loaded,
        results_ready=results_ready,
        custom_rules_loaded=custom_rules_loaded,
        roles_filename=session.get(SESSION_ROLES_FILENAME, ''),
        rules_filename=session.get(SESSION_RULES_FILENAME, ''),
    )


@app.route('/import-roles', methods=['GET', 'POST'])
def import_roles():
    preview_data = None
    preview_cols = []
    current_filename = session.get(SESSION_ROLES_FILENAME, '')

    if request.method == 'POST':
        if 'file' not in request.files:
            flash('No file selected.', 'danger')
            return redirect(request.url)
        f = request.files['file']
        if f.filename == '':
            flash('No file selected.', 'danger')
            return redirect(request.url)
        if not allowed_file(f.filename):
            flash('Invalid file type. Please upload a CSV or Excel file.', 'danger')
            return redirect(request.url)

        filename = secure_filename(f.filename)
        file_content = f.read()

        try:
            df, warnings = sod_engine.load_roles_from_csv(file_content, filename)
        except ValueError as e:
            flash(str(e), 'danger')
            return redirect(request.url)

        df_to_session_key(df, SESSION_ROLES)
        session[SESSION_ROLES_FILENAME] = filename
        # Clear previous results when new roles are loaded
        if SESSION_RESULTS in session:
            old_path = session.pop(SESSION_RESULTS)
            if old_path and os.path.exists(old_path):
                try:
                    os.remove(old_path)
                except OSError:
                    pass

        for w in warnings:
            flash(w, 'warning')

        flash(
            f'Successfully loaded {len(df):,} role assignments for {df["User"].nunique():,} users '
            f'from <strong>{filename}</strong>.',
            'success'
        )
        return redirect(url_for('import_roles'))

    roles_df = get_roles_df()
    if roles_df is not None and not roles_df.empty:
        preview_data = roles_df.head(20).to_dict(orient='records')
        preview_cols = list(roles_df.columns)

    return render_template(
        'import_roles.html',
        preview_data=preview_data,
        preview_cols=preview_cols,
        current_filename=current_filename,
    )


@app.route('/sod-matrix')
def sod_matrix():
    rules_df = get_effective_rules_df()
    rules = rules_df.to_dict(orient='records')
    builtin_count = len([r for r in rules if r.get('Source') == 'Built-in'])
    custom_count = len([r for r in rules if r.get('Source') == 'Custom'])
    return render_template(
        'sod_matrix.html',
        rules=rules,
        builtin_count=builtin_count,
        custom_count=custom_count,
    )


@app.route('/upload-rules', methods=['GET', 'POST'])
def upload_rules():
    current_filename = session.get(SESSION_RULES_FILENAME, '')

    if request.method == 'POST':
        append_mode = request.form.get('mode', 'append') == 'append'

        if 'file' not in request.files:
            flash('No file selected.', 'danger')
            return redirect(request.url)
        f = request.files['file']
        if f.filename == '':
            flash('No file selected.', 'danger')
            return redirect(request.url)
        if not allowed_file(f.filename):
            flash('Invalid file type. Please upload a CSV or Excel file.', 'danger')
            return redirect(request.url)

        filename = secure_filename(f.filename)
        file_content = f.read()

        try:
            df, warnings = sod_engine.load_rules_from_csv(file_content, filename)
        except ValueError as e:
            flash(str(e), 'danger')
            return redirect(request.url)

        df_to_session_key(df, SESSION_CUSTOM_RULES)
        session[SESSION_RULES_FILENAME] = filename
        session[SESSION_RULES_APPEND] = append_mode

        for w in warnings:
            flash(w, 'warning')

        mode_str = 'appended to built-in rules' if append_mode else 'replacing built-in rules'
        flash(
            f'Successfully loaded {len(df):,} custom SOD rules from <strong>{filename}</strong> ({mode_str}).',
            'success'
        )
        return redirect(url_for('sod_matrix'))

    return render_template('upload_rules.html', current_filename=current_filename)


@app.route('/run-analysis', methods=['POST'])
def run_analysis():
    roles_df = get_roles_df()
    if roles_df is None or roles_df.empty:
        flash('Please import roles data before running analysis.', 'danger')
        return redirect(url_for('index'))

    rules_df = get_effective_rules_df()
    if rules_df.empty:
        flash('No SOD rules found. Please check the rules configuration.', 'danger')
        return redirect(url_for('index'))

    try:
        results_df = sod_engine.run_sod_analysis(roles_df, rules_df)
    except Exception as e:
        flash(f'Analysis failed: {str(e)}', 'danger')
        return redirect(url_for('index'))

    df_to_session_key(results_df, SESSION_RESULTS)

    conflict_count = len(results_df)
    if conflict_count == 0:
        flash('Analysis complete. No SOD conflicts were detected.', 'success')
    else:
        high = len(results_df[results_df['Risk_Level'] == 'High'])
        med = len(results_df[results_df['Risk_Level'] == 'Medium'])
        low = len(results_df[results_df['Risk_Level'] == 'Low'])
        flash(
            f'Analysis complete. Found <strong>{conflict_count}</strong> SOD conflicts: '
            f'<span class="text-danger">{high} High</span>, '
            f'<span class="text-warning">{med} Medium</span>, '
            f'<span class="text-success">{low} Low</span>.',
            'warning'
        )

    return redirect(url_for('results'))


@app.route('/results')
def results():
    results_df = get_results_df()
    roles_df = get_roles_df()

    if results_df is None:
        flash('No analysis results available. Please run the analysis first.', 'info')
        return redirect(url_for('index'))

    conflicts = results_df.to_dict(orient='records') if not results_df.empty else []

    # Stats
    total_users = roles_df['User'].nunique() if roles_df is not None and not roles_df.empty else 0
    users_with_conflicts = results_df['User'].nunique() if not results_df.empty else 0
    high_count = len(results_df[results_df['Risk_Level'] == 'High']) if not results_df.empty else 0
    medium_count = len(results_df[results_df['Risk_Level'] == 'Medium']) if not results_df.empty else 0
    low_count = len(results_df[results_df['Risk_Level'] == 'Low']) if not results_df.empty else 0

    # Unique users for filter dropdown
    users_list = sorted(results_df['User'].unique().tolist()) if not results_df.empty else []

    return render_template(
        'results.html',
        conflicts=conflicts,
        total_conflicts=len(conflicts),
        total_users=total_users,
        users_with_conflicts=users_with_conflicts,
        high_count=high_count,
        medium_count=medium_count,
        low_count=low_count,
        users_list=users_list,
    )


@app.route('/download-results')
def download_results():
    results_df = get_results_df()
    if results_df is None or results_df.empty:
        flash('No results to download.', 'warning')
        return redirect(url_for('results'))

    buf = io.StringIO()
    results_df.to_csv(buf, index=False)
    buf.seek(0)
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    return send_file(
        io.BytesIO(buf.getvalue().encode('utf-8')),
        mimetype='text/csv',
        as_attachment=True,
        download_name=f'sod_conflicts_{timestamp}.csv'
    )


@app.route('/download-sample-roles')
def download_sample_roles():
    """Provide a sample roles CSV for download."""
    sample = (
        "User,Role,Transaction\n"
        "JSMITH,Z_FI_AP_CLERK,FB60\n"
        "JSMITH,Z_FI_AP_CLERK,FB65\n"
        "JSMITH,Z_FI_PAYMENT,F110\n"
        "MJONES,Z_MM_BUYER,ME21N\n"
        "MJONES,Z_MM_GR,MIGO\n"
        "KWILSON,Z_BASIS_ADMIN,SU01\n"
        "KWILSON,Z_FI_AP_CLERK,FB60\n"
        "ALOPEZ,Z_MM_BUYER,ME21N\n"
        "ALOPEZ,Z_MM_INVOICE,MIRO\n"
        "BCHEN,Z_FI_GL,FB50\n"
        "BCHEN,Z_FI_PAYMENT,F110\n"
    )
    return send_file(
        io.BytesIO(sample.encode('utf-8')),
        mimetype='text/csv',
        as_attachment=True,
        download_name='sample_roles.csv'
    )


@app.route('/download-sample-rules')
def download_sample_rules():
    """Provide a sample SOD rules CSV for download."""
    sample = (
        "Rule_ID,Rule_Name,Transaction_1,Transaction_2,Risk_Level,Description\n"
        "CUSTOM001,Custom PO Approval vs GR,ME29N,MIGO,High,Approver of POs should not receive goods\n"
        "CUSTOM002,Budget Create vs Actual Post,KO01,KB11N,Medium,Budget creation and actual posting should be segregated\n"
    )
    return send_file(
        io.BytesIO(sample.encode('utf-8')),
        mimetype='text/csv',
        as_attachment=True,
        download_name='sample_sod_rules.csv'
    )


@app.route('/clear-session', methods=['POST'])
def clear_session():
    """Clear all uploaded session data."""
    # Clean up temp files
    for key in [SESSION_ROLES, SESSION_CUSTOM_RULES, SESSION_RESULTS]:
        path = session.get(key)
        if path and os.path.exists(path):
            try:
                os.remove(path)
            except OSError:
                pass

    session.clear()
    flash('All session data has been cleared.', 'info')
    return redirect(url_for('index'))


@app.route('/remove-custom-rules', methods=['POST'])
def remove_custom_rules():
    path = session.get(SESSION_CUSTOM_RULES)
    if path and os.path.exists(path):
        try:
            os.remove(path)
        except OSError:
            pass
    session.pop(SESSION_CUSTOM_RULES, None)
    session.pop(SESSION_RULES_FILENAME, None)
    session.pop(SESSION_RULES_APPEND, None)
    flash('Custom SOD rules removed. Using built-in rules only.', 'info')
    return redirect(url_for('sod_matrix'))


@app.errorhandler(413)
def too_large(e):
    flash('File too large. Maximum upload size is 16 MB.', 'danger')
    return redirect(url_for('index'))


@app.errorhandler(404)
def not_found(e):
    return render_template('base.html'), 404


if __name__ == '__main__':
    os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
    app.run(debug=True, host='0.0.0.0', port=5000)
