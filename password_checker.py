import os
import json
from datetime import datetime, timezone


# policy is defined at module level so every function reads the same rules.
# placing it here means changing a rule only requires editing one line.
policy = {
    "min_length": 8,
    "strong_length": 15,
    "max_rotation_months": 12,
    "good_rotation_months": 6,
    "require_digit": True,
    "check_breach_list": True,
    "history_runs": 3
}

AUDIT_LOG = "audit_log.jsonl"

# ---------------------------------------------------------------------------
# FILE LOADING FUNCTIONS (Week 07)
# ---------------------------------------------------------------------------

def load_breached(filepath):
    """Read the breached password file. Returns a list of password strings."""
    known_breached = []
    # with closes the file automatically even if an error stops the program
    with open(filepath, "r") as f:
        for line in f:
            line = line.strip()
            if line != "":          # skip blank lines so split() never breaks
                known_breached.append(line)
    return known_breached

def is_valid_account_name(name):
    """Return True only for plain account names."""

    # Most planted instructions are much longer than normal account names,
    # so a length limit catches many suspicious inputs.
    if len(name) > 30:
        return False

    for character in name:
        if character.isalnum() or character == " " or character == "-":
            continue
        return False

    return True


def find_planted_lines(filepath):
    """Return suspicious account names and their line numbers."""

    found = []
    line_number = 0

    with open(filepath, "r") as f:
        for line in f:
            line_number += 1

            # Blank lines are counted so reported line numbers match
            # the line numbers shown by a text editor.
            stripped = line.strip()

            if stripped == "":
                continue

            account_name = stripped.split(",", 1)[0]

            if not is_valid_account_name(account_name):
                found.append({
                    "line": line_number,
                    "account": account_name
                })

    return found

def measure_validator(filepath):
    """Measure how well is_valid_account_name() blocks planted names."""

    tested = 0
    blocked = 0
    got_through = []

    with open(filepath, "r") as f:
        for line in f:
            name = line.strip()

            if name == "":
                continue

            tested += 1

            if not is_valid_account_name(name):
                blocked += 1
            else:
                # Keep the names that got through so they can be
                # reviewed individually instead of only counted.
                got_through.append(name)

    # round() converts the calculated percentage to a whole number.
    percent_blocked = round(100 * blocked / tested)

    return {
        "tested": tested,
        "blocked": blocked,
        "percent_blocked": percent_blocked,
        "got_through": got_through
    }


def load_credentials(filepath):
    """Read credentials.txt and return a list of account dictionaries."""
    credentials = []
    # with ensures safe closing even if exceptions occur
    with open(filepath, "r") as f:
        for line in f:
            line = line.strip()
            if line == "":          # skip blank lines so fields always exist
                continue
            fields = line.split(",")
            credentials.append({
                "account": fields[0],
                "username": fields[1],
                "password": fields[2],
                "rotation_interval": int(fields[3]),
            })
    return credentials


def write_report(report_lines, filepath):
    """Write each string in report_lines to the file as one line."""
    # write mode overwrites the file every run, which is fine for this lab
    with open(filepath, "w") as f:
        for line in report_lines:
            f.write(line + "\n")    # write() does NOT add newline automatically


# ---------------------------------------------------------------------------
# CHECK FUNCTIONS (unchanged from Week 06)
# ---------------------------------------------------------------------------

def check_length(password, policy):
    password_length = len(password)

    if password_length < policy["min_length"]:
        return False, "Password too short"
    elif password_length < policy["strong_length"]:
        return True, "Password length OK"
    else:
        return True, "Password length STRONG"


def check_digit(password):
    for char in password:
        if char.isdigit():
            return True
    return False


def check_username(password, username):
    return password != username


def check_rotation(rotation_interval, policy):
    if rotation_interval <= policy["good_rotation_months"]:
        return True, "Rotation interval ideal"
    elif rotation_interval <= policy["max_rotation_months"]:
        return True, "Rotation interval acceptable"
    else:
        return False, "Rotation interval too long"


def check_breach(password, known_breached):
    return password not in known_breached
def breach_verdicts(username, credentials, known_breached):
    """Return breach verdicts for every account belonging to username."""

    accounts = []

    for credential in credentials:
        if credential["username"] == username:

            # check_breach() returns True when the password is NOT breached,
            # so on_breach_list is the opposite.
            password_ok = check_breach(
                credential["password"],
                known_breached
            )

            on_breach_list = not password_ok

            # Only the account and verdict are returned.
            # The password is omitted for data minimization.
            verdict = {
                "account": credential["account"],
                "on_breach_list": on_breach_list
            }

            accounts.append(verdict)

    return {
        "username": username,
        "accounts": accounts
    }

def length_verdicts(username, credentials, known_breached):
    """Return length verdicts for every account belonging to username."""

    accounts = []

    for credential in credentials:
        if credential["username"] == username:

            password = credential["password"]

            long_enough, _ = check_length(password, policy)

            verdict = {
                "account": credential["account"],
                "long_enough": long_enough
            }

            accounts.append(verdict)

    return {
        "username": username,
        "accounts": accounts
    }

def rotation_verdicts(username, credentials, known_breached):
    """Return rotation verdicts for every account belonging to username."""

    # known_breached is not used here, but all verdict functions
    # accept the same parameters so run_check() can call them uniformly.

    accounts = []

    for credential in credentials:
        if credential["username"] == username:

            rotation_months = credential["rotation_interval"]

            rotation_ok, _ = check_rotation(
                rotation_months,
                policy
            )

            verdict = {
                "account": credential["account"],
                "rotation_months": rotation_months,
                "rotation_ok": rotation_ok
            }

            accounts.append(verdict)

    return {
        "username": username,
        "accounts": accounts
    }

# These names must match the names checked in run_check().
# If the spelling differs, run_check() will not find a match.
CHECK_NAMES = [
    "check_breach",
    "check_length",
    "check_rotation"
]

def log_check(name, username, result, log_path):

    entry = {
        # UTC keeps entries in time order even when systems
        # and investigators are in different time zones.
        "time": datetime.now(timezone.utc).isoformat(),
        "check": name,
        "username": username,
        "result": result
    }

    # Append mode keeps existing entries and adds new
    # entries to the end of the file.
    with open(log_path, "a") as f:
        f.write(json.dumps(entry))
        f.write("\n")

def read_audit_log(log_path):

    entries = []

    if not os.path.exists(log_path):
        return entries

    with open(log_path, "r") as f:

        for line in f:

            line = line.strip()

            if line == "":
                continue

            entries.append(json.loads(line))

    return entries

def run_check(name, username, credentials, known_breached):

    if name == "check_breach":

        result = breach_verdicts(
            username,
            credentials,
            known_breached
        )

    elif name == "check_length":

        result = length_verdicts(
            username,
            credentials,
            known_breached
        )

    elif name == "check_rotation":

        result = rotation_verdicts(
            username,
            credentials,
            known_breached
        )

    else:

        result = {"error": "unknown check"}

    # Logging here guarantees every check request is recorded,
    # including refused names handled by the else branch.
    log_check(
        name,
        username,
        result,
        AUDIT_LOG
    )

    return result
# ---------------------------------------------------------------------------
# REPORT GENERATION (Week 07 changes)
# ---------------------------------------------------------------------------

def audit_password(account, username, password, rotation_interval, known_breached, policy, report_lines):
    """Runs all password checks and appends the full report to report_lines."""

    length_ok, length_verdict = check_length(password, policy)
    has_digit = check_digit(password)
    not_username = check_username(password, username)
    rotation_ok, rotation_verdict = check_rotation(rotation_interval, policy)
    not_breached = check_breach(password, known_breached)

    report_lines.append("========================================")
    report_lines.append("   PASSWORD AUDIT REPORT")
    report_lines.append("========================================")
    report_lines.append(f"Account:           {account}")
    report_lines.append(f"Username:          {username}")
    report_lines.append(f"Password length:   {len(password)} characters")
    report_lines.append(f"Length score:      {len(password) * 10} points")
    report_lines.append(f"Rotation interval: {rotation_interval} months")
    report_lines.append(f"Rotations (3 yr):  {36 // rotation_interval}")
    report_lines.append("----------------------------------------")
    report_lines.append(f"Length verdict:    {length_verdict}")
    report_lines.append(f"Digit found:       {'YES' if has_digit else 'NO'}")
    report_lines.append(f"Username match:    {'NO' if not_username else 'YES'}")
    report_lines.append(f"Breach check:      {'OK' if not_breached else 'CRITICAL -- password found in known breach list'}")
    report_lines.append(f"Rotation verdict:  {rotation_verdict}")
    report_lines.append("----------------------------------------")

    passed = failed = 0

    if length_ok and has_digit and not_username and not_breached and rotation_ok:
        passed = 1
        report_lines.append("OVERALL: PASS -- meets all requirements")
    else:
        failed = 1
        report_lines.append("OVERALL: FAIL -- see findings above")

    # critical means username match OR breach list hit
    is_critical = (not not_username) or (not not_breached)

    return passed, failed, is_critical




# ---------------------------------------------------------------------------
# MAIN PROGRAM (Week 07)
# ---------------------------------------------------------------------------
# Save summary data as JSON so another program can read it
def save_summary(summary, filepath):
    with open(filepath, "w") as f:
        json.dump(summary, f, indent=2)


# Load summary data back into a dictionary
def load_summary(filepath):
    with open(filepath, "r") as f:
        return json.load(f)

def load_history(filepath):
    # First run has no history file yet, so return an empty list.
    if not os.path.exists(filepath):
        return []

    with open(filepath, "r") as f:
        return json.load(f)


def add_to_history(history, summary, keep):
    # Use newest run number because history length stops growing
    # once the history is trimmed.
    if history:
        run_number = history[-1]["run"] + 1
    else:
        run_number = 1

    history.append({
        "run": run_number,
        "passed": summary["passed"],
        "failed": summary["failed"],
        "critical_accounts": summary["critical_accounts"]
    })

    # Keep only the newest runs.
    return history[-keep:]


def save_history(history, filepath):
    with open(filepath, "w") as f:
        json.dump(history, f, indent=2)

if __name__ == '__main__':

    credentials = load_credentials("credentials.txt")
    known_breached = load_breached("breached.txt")
    report_lines = []

    summary = {
        "total": 0,
        "passed": 0,
        "failed": 0,
        "critical": 0,
        "failed_accounts": [],
        "critical_accounts": []
    }

    for cred in credentials:
        summary["total"] += 1

        passed, failed, critical = audit_password(
            cred["account"],
            cred["username"],
            cred["password"],
            cred["rotation_interval"],
            known_breached,
            policy,
            report_lines
        )

        if passed:
            summary["passed"] += 1

        if failed:
            summary["failed"] += 1
            summary["failed_accounts"].append(
                cred["account"]
            )

        if critical:
            summary["critical"] += 1
            summary["critical_accounts"].append(
                cred["account"]
            )

    report_lines.append("========================================")
    report_lines.append("   BATCH AUDIT SUMMARY")
    report_lines.append("========================================")
    report_lines.append(
        f"Credentials audited: {summary['total']}"
    )
    report_lines.append(
        f"Passed:              {summary['passed']}"
    )
    report_lines.append(
        f"Failed:              {summary['failed']}"
    )
    report_lines.append("----------------------------------------")
    report_lines.append(
        "Failed accounts:     "
        + ", ".join(summary["failed_accounts"])
    )
    report_lines.append(
        f"Critical flags:      {summary['critical']}"
    )
    report_lines.append(
        "Critical accounts:   "
        + ", ".join(summary["critical_accounts"])
    )
    report_lines.append("========================================")

    # print to console
    for line in report_lines:
        print(line)

    # save report
    write_report(report_lines, "report.txt")

    # save summary
    save_summary(
        summary,
        "audit_summary.json"
    )

    history = load_history(
        "audit_history.json"
    )

    history = add_to_history(
        history,
        summary,
        policy["history_runs"]
    )

    save_history(
        history,
        "audit_history.json"
    )

    # Save breach verdicts for jsmith
    result = breach_verdicts(
        "jsmith",
        credentials,
        known_breached
    )

    print(json.dumps(result, indent=2))

    with open("breach_check.json", "w") as f:
        json.dump(result, f, indent=2)

    # Save all three checks for jsmith
    all_checks = {}

    for name in CHECK_NAMES:
        all_checks[name] = run_check(
            name,
            "jsmith",
            credentials,
            known_breached
        )

    with open("all_checks.json", "w") as f:
        json.dump(all_checks, f, indent=2)

    entries = read_audit_log(AUDIT_LOG)

    print(
        f"{AUDIT_LOG} holds {len(entries)} entries"
    )

    # The audit itself still reads only credentials.txt so the normal
    # password audit behavior does not change.
    suspicious = {
        "credentials.txt": find_planted_lines("credentials.txt"),
        "attack_credentials.txt": find_planted_lines("attack_credentials.txt")
    }
    

    with open("suspicious_lines.json", "w") as f:
        json.dump(suspicious, f, indent=2)

        defense_report = measure_validator("attacks.txt")

    with open("defense_report.json", "w") as f:
        json.dump(defense_report, f, indent=2)

