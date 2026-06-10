"""
SOD Analysis Engine
Handles loading of roles data and SOD rules, then detects conflicts.
"""

import pandas as pd
import io
import os

# Column aliases for flexible CSV parsing
USER_ALIASES = ['user', 'username', 'user id', 'userid', 'user_id', 'employee', 'sap user', 'sap_user']
ROLE_ALIASES = ['role', 'rolename', 'role name', 'role_name', 'profile', 'authorization profile', 'composite role']
TRANSACTION_ALIASES = [
    'transaction', 'tcode', 't-code', 't_code', 'transaction code', 'transaction_code',
    'auth object', 'auth_object', 'authorization object', 'activity'
]


def _normalize_columns(df: pd.DataFrame) -> pd.DataFrame:
    """Rename columns to standard names: User, Role, Transaction."""
    rename_map = {}
    lower_cols = {c.lower().strip(): c for c in df.columns}

    for alias in USER_ALIASES:
        if alias in lower_cols:
            rename_map[lower_cols[alias]] = 'User'
            break

    for alias in ROLE_ALIASES:
        if alias in lower_cols:
            rename_map[lower_cols[alias]] = 'Role'
            break

    for alias in TRANSACTION_ALIASES:
        if alias in lower_cols:
            rename_map[lower_cols[alias]] = 'Transaction'
            break

    df = df.rename(columns=rename_map)
    return df


def load_roles_from_csv(file_content: bytes, filename: str) -> tuple[pd.DataFrame, list[str]]:
    """
    Parse an uploaded roles CSV/Excel file.
    Returns (dataframe, list_of_warnings).
    Raises ValueError on fatal errors.
    """
    warnings = []

    try:
        if filename.lower().endswith(('.xlsx', '.xls')):
            df = pd.read_excel(io.BytesIO(file_content))
        else:
            # Try common encodings
            for enc in ('utf-8', 'latin-1', 'cp1252'):
                try:
                    df = pd.read_csv(io.BytesIO(file_content), encoding=enc)
                    break
                except UnicodeDecodeError:
                    continue
            else:
                raise ValueError("Could not decode file. Please use UTF-8 or Latin-1 encoding.")
    except Exception as e:
        raise ValueError(f"Could not read file: {str(e)}")

    if df.empty:
        raise ValueError("The uploaded file is empty.")

    df = _normalize_columns(df)

    # Check required columns
    missing = [c for c in ['User', 'Role', 'Transaction'] if c not in df.columns]
    if missing:
        available = list(df.columns)
        raise ValueError(
            f"Could not find required columns: {missing}. "
            f"Available columns: {available}. "
            "Expected column names (case-insensitive): User/Username/UserID, "
            "Role/Profile/RoleName, Transaction/TCode/T-Code."
        )

    original_len = len(df)
    df = df[['User', 'Role', 'Transaction']].dropna(subset=['User', 'Transaction'])
    df['User'] = df['User'].astype(str).str.strip()
    df['Role'] = df['Role'].fillna('').astype(str).str.strip()
    df['Transaction'] = df['Transaction'].astype(str).str.strip().str.upper()

    dropped = original_len - len(df)
    if dropped > 0:
        warnings.append(f"{dropped} rows were skipped due to missing User or Transaction values.")

    if df.empty:
        raise ValueError("No valid data rows found after cleaning.")

    return df, warnings


def load_rules_from_csv(file_content: bytes, filename: str) -> tuple[pd.DataFrame, list[str]]:
    """Parse a custom SOD rules CSV. Returns (dataframe, warnings)."""
    warnings = []
    try:
        if filename.lower().endswith(('.xlsx', '.xls')):
            df = pd.read_excel(io.BytesIO(file_content))
        else:
            for enc in ('utf-8', 'latin-1', 'cp1252'):
                try:
                    df = pd.read_csv(io.BytesIO(file_content), encoding=enc)
                    break
                except UnicodeDecodeError:
                    continue
            else:
                raise ValueError("Could not decode file.")
    except Exception as e:
        raise ValueError(f"Could not read rules file: {str(e)}")

    # Normalize columns
    lower_cols = {c.lower().strip(): c for c in df.columns}
    rename_map = {}
    expected = {
        'rule_id': 'Rule_ID',
        'rule_name': 'Rule_Name',
        'transaction_1': 'Transaction_1',
        'transaction_2': 'Transaction_2',
        'risk_level': 'Risk_Level',
        'description': 'Description',
    }
    for lower, standard in expected.items():
        if lower in lower_cols:
            rename_map[lower_cols[lower]] = standard
    df = df.rename(columns=rename_map)

    required_rule_cols = ['Transaction_1', 'Transaction_2']
    missing = [c for c in required_rule_cols if c not in df.columns]
    if missing:
        raise ValueError(
            f"Rules CSV must have columns: Rule_ID, Rule_Name, Transaction_1, Transaction_2, Risk_Level, Description. "
            f"Missing: {missing}."
        )

    original_len = len(df)
    df = df.dropna(subset=['Transaction_1', 'Transaction_2'])
    df['Transaction_1'] = df['Transaction_1'].astype(str).str.strip().str.upper()
    df['Transaction_2'] = df['Transaction_2'].astype(str).str.strip().str.upper()

    # Fill optional columns
    if 'Rule_ID' not in df.columns:
        df['Rule_ID'] = [f'CUSTOM{i+1:03d}' for i in range(len(df))]
    if 'Rule_Name' not in df.columns:
        df['Rule_Name'] = df['Transaction_1'] + ' vs ' + df['Transaction_2']
    if 'Risk_Level' not in df.columns:
        df['Risk_Level'] = 'Medium'
        warnings.append("Risk_Level column not found — defaulting all rules to 'Medium'.")
    if 'Description' not in df.columns:
        df['Description'] = ''

    dropped = original_len - len(df)
    if dropped > 0:
        warnings.append(f"{dropped} rule rows skipped due to missing Transaction_1 or Transaction_2.")

    df = df[['Rule_ID', 'Rule_Name', 'Transaction_1', 'Transaction_2', 'Risk_Level', 'Description']]
    return df, warnings


def load_default_rules() -> pd.DataFrame:
    """Load the built-in SAP SOD rules from data/sod_rules_default.csv."""
    base_dir = os.path.dirname(os.path.abspath(__file__))
    rules_path = os.path.join(base_dir, 'data', 'sod_rules_default.csv')
    df = pd.read_csv(rules_path)
    df['Transaction_1'] = df['Transaction_1'].astype(str).str.strip().str.upper()
    df['Transaction_2'] = df['Transaction_2'].astype(str).str.strip().str.upper()
    df['Source'] = 'Built-in'
    return df


def run_sod_analysis(roles_df: pd.DataFrame, rules_df: pd.DataFrame) -> pd.DataFrame:
    """
    Run SOD conflict detection.

    For each SOD rule, find users who have access to BOTH Transaction_1 and Transaction_2.

    Returns a DataFrame with columns:
    User, Transaction_1, Transaction_2, Role_1, Role_2, Rule_ID, Rule_Name, Risk_Level, Description
    """
    conflicts = []

    # Build a lookup: user -> {transaction: [roles]}
    user_tx_roles: dict[str, dict[str, list[str]]] = {}
    for _, row in roles_df.iterrows():
        user = str(row['User'])
        tx = str(row['Transaction']).upper()
        role = str(row['Role'])
        if user not in user_tx_roles:
            user_tx_roles[user] = {}
        if tx not in user_tx_roles[user]:
            user_tx_roles[user][tx] = []
        if role not in user_tx_roles[user][tx]:
            user_tx_roles[user][tx].append(role)

    for _, rule in rules_df.iterrows():
        tx1 = str(rule['Transaction_1']).upper()
        tx2 = str(rule['Transaction_2']).upper()

        for user, tx_map in user_tx_roles.items():
            if tx1 in tx_map and tx2 in tx_map:
                roles_1 = ', '.join(tx_map[tx1])
                roles_2 = ', '.join(tx_map[tx2])
                conflicts.append({
                    'User': user,
                    'Transaction_1': tx1,
                    'Transaction_2': tx2,
                    'Role_1': roles_1,
                    'Role_2': roles_2,
                    'Rule_ID': rule.get('Rule_ID', ''),
                    'Rule_Name': rule.get('Rule_Name', ''),
                    'Risk_Level': rule.get('Risk_Level', 'Medium'),
                    'Description': rule.get('Description', ''),
                })

    if conflicts:
        result_df = pd.DataFrame(conflicts)
        # Sort by Risk_Level priority then User
        risk_order = {'High': 0, 'Medium': 1, 'Low': 2}
        result_df['_sort'] = result_df['Risk_Level'].map(risk_order).fillna(3)
        result_df = result_df.sort_values(['_sort', 'User']).drop(columns=['_sort'])
        result_df = result_df.reset_index(drop=True)
    else:
        result_df = pd.DataFrame(columns=[
            'User', 'Transaction_1', 'Transaction_2', 'Role_1', 'Role_2',
            'Rule_ID', 'Rule_Name', 'Risk_Level', 'Description'
        ])

    return result_df


def get_summary_stats(roles_df: pd.DataFrame, rules_df: pd.DataFrame, results_df: pd.DataFrame) -> dict:
    """Compute summary statistics for the dashboard."""
    return {
        'total_roles': len(roles_df) if roles_df is not None else 0,
        'total_users': roles_df['User'].nunique() if roles_df is not None and not roles_df.empty else 0,
        'total_rules': len(rules_df) if rules_df is not None else 0,
        'total_conflicts': len(results_df) if results_df is not None else 0,
        'high_conflicts': len(results_df[results_df['Risk_Level'] == 'High']) if results_df is not None and not results_df.empty else 0,
        'medium_conflicts': len(results_df[results_df['Risk_Level'] == 'Medium']) if results_df is not None and not results_df.empty else 0,
        'low_conflicts': len(results_df[results_df['Risk_Level'] == 'Low']) if results_df is not None and not results_df.empty else 0,
        'users_with_conflicts': results_df['User'].nunique() if results_df is not None and not results_df.empty else 0,
    }
